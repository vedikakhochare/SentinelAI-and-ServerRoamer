'use strict';

const express =
  require('express');

const {
  getMailStatus,
  sendMail,
} = require('./mailer');

const router =
  express.Router();

router.get(
  '/status',
  (
    req,
    res
  ) => {
    try {
      const status =
        getMailStatus();

      return res.json({
        success:
          true,

        mail:
          status,
      });
    } catch (
      error
    ) {
      console.error(
        '[mail] Failed to read mail status:',
        error instanceof Error
          ? error.message
          : String(
              error
            )
      );

      return res
        .status(500)
        .json({
          success:
            false,

          error:
            'Unable to determine SentinelAI mail status.',
        });
    }
  }
);

router.post(
  '/test',
  async (
    req,
    res
  ) => {
    try {
      const result =
        await sendMail({
          subject:
            'SentinelAI Email Integration Test',

          text:
            'This is a SentinelAI email integration test.',
        });

      if (
        result.sent
      ) {
        return res.json({
          success:
            true,

          message:
            'SentinelAI test email was sent successfully.',

          mail:
            result,
        });
      }

      if (
        result.skipped
      ) {
        return res.json({
          success:
            true,

          message:
            result.reason ||
            'Email delivery was skipped.',

          mail:
            result,
        });
      }

      return res
        .status(400)
        .json({
          success:
            false,

          message:
            'SentinelAI test email could not be sent.',

          mail:
            result,
        });
    } catch (
      error
    ) {
      console.error(
        '[mail] Test email failed:',
        error instanceof Error
          ? error.message
          : String(
              error
            )
      );

      return res
        .status(500)
        .json({
          success:
            false,

          error:
            'SentinelAI test email failed.',
        });
    }
  }
);


// Receive already-sanitized workspace reports from the local extension.
const reportMailLastSent = new Map();
const reportMailInFlight = new Map();

router.post('/report', async (req, res) => {
  const address = req.socket.remoteAddress;
  const host = String(req.headers.host || '')
    .replace(/:\d+$/, '').toLowerCase();

  if (!['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(address) ||
      !['localhost', '127.0.0.1', '[::1]', '::1'].includes(host) ||
      (req.headers.origin &&
        req.headers.origin !== `http://${req.headers.host}`) ||
      (req.headers['sec-fetch-site'] &&
        req.headers['sec-fetch-site'] !== 'none')) {
    return res.status(403).json({
      success: false,
      error: 'Report mail endpoint is restricted to local requests.'
    });
  }

  const { workspaceId, json, markdown } = req.body || {};

  if (typeof workspaceId !== 'string' ||
      !/^[a-f0-9]{64}$/.test(workspaceId) ||
      typeof json !== 'string' ||
      typeof markdown !== 'string' ||
      Buffer.byteLength(json) > 1500000 ||
      Buffer.byteLength(markdown) > 1500000 ||
      !markdown.startsWith('# SentinelAI Security Report\n')) {
    return res.status(400).json({
      success: false,
      error: 'Invalid or oversized SentinelAI report.'
    });
  }

  let parsed;
  try {
    parsed = JSON.parse(json);
  } catch {
    return res.status(400).json({
      success: false,
      error: 'Report JSON is invalid.'
    });
  }

  if (parsed?.format !== 'sentinelai-project-report' ||
      ![1, 2, 3].includes(parsed.schemaVersion)) {
    return res.status(400).json({
      success: false,
      error: 'Unrecognized SentinelAI report format.'
    });
  }

  const crypto = require('node:crypto');
  const digest = crypto.createHash('sha256')
    .update(json).update('\0').update(markdown).digest('hex');
  const key = workspaceId + ':' + digest;

  if (reportMailLastSent.get(workspaceId) === digest) {
    return res.json({
      success: true,
      mail: { sent: true, alreadySent: true }
    });
  }

  try {
    let pending = reportMailInFlight.get(key);

    if (!pending) {
      pending = (async () => {
        const result = await sendMail({
          subject: 'SentinelAI - Updated Project Security Report',
          text: [
            'Dear Supervisor,',
            '',
            'Please find attached the latest available SentinelAI',
            'project security report.',
            '',
            'The report contains the sections completed so far.',
            'Safe Simulation and Project Validation are optional.',
            '',
            'Regards,',
            'SentinelAI Security'
          ].join('\n'),
          attachments: [
            {
              filename: 'sentinelai-report.md',
              content: markdown,
              contentType: 'text/markdown'
            },
            {
              filename: 'sentinelai-report.json',
              content: json,
              contentType: 'application/json'
            }
          ]
        });

        if (result.sent) reportMailLastSent.set(workspaceId, digest);
        return result;
      })();

      reportMailInFlight.set(key, pending);
    }

    const result = await pending;

    if (result.sent) {
      console.log('[mail] Workspace report accepted for delivery.');
      return res.json({ success: true, mail: result });
    }

    if (result.skipped) {
      return res.json({ success: true, mail: result });
    }

    console.error('[mail] Workspace report delivery failed.');
    return res.status(502).json({
      success: false,
      error: 'SMTP report delivery failed.'
    });
  } catch (error) {
    console.error('[mail] Workspace report delivery error:', error.message);
    return res.status(500).json({
      success: false,
      error: 'Unable to send security report.'
    });
  } finally {
    reportMailInFlight.delete(key);
  }
});

module.exports =
  router;