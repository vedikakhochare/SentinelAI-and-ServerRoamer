'use strict';

const axios = require('axios');

const OLLAMA_URL =
    process.env.OLLAMA_URL ||
    'http://localhost:11434/api/generate';

const MODEL =
    process.env.MODEL ||
    'qwen2.5:3b';

const OLLAMA_THREADS = Number(process.env.OLLAMA_NUM_THREADS || 4);

const OLLAMA_OPTIONS = {
    temperature: 0.1,
    num_predict: Number(process.env.OLLAMA_NUM_PREDICT || 420),
    num_ctx: Number(process.env.OLLAMA_NUM_CTX || 4096),
    num_thread: OLLAMA_THREADS,
    top_p: 0.9,
    top_k: 40,
    repeat_penalty: 1.1,
};

async function askOllama(prompt, system) {
    const timerLabel =
        `Ollama Response ${Date.now()}-${Math.random()
            .toString(36)
            .slice(2, 8)}`;

    if (process.env.SENTINEL_LLM_VERBOSE === '1') console.log(`[LLM] Sending request to Ollama using ${MODEL}...`);

    console.time(timerLabel);

    try {
        const response = await axios.post(
            OLLAMA_URL,
            {
                model: MODEL,
                prompt,
                ...(system ? { system } : {}),
                stream: false,
                format: 'json',
                keep_alive: process.env.OLLAMA_KEEP_ALIVE || '5m',
                options: OLLAMA_OPTIONS,
            },
            {
                timeout: Number(process.env.OLLAMA_TIMEOUT_MS || 150000),
            }
        );

        console.timeEnd(timerLabel);

        if (response.data?.error) {
            throw new Error(
                response.data.error
            );
        }

        if (
            !response.data ||
            typeof response.data.response !== 'string'
        ) {
            throw new Error(
                'Invalid Ollama response'
            );
        }

        return response.data.response;
    } catch (error) {
        console.timeEnd(timerLabel);

        console.error('[LLM] Request failed:', error.response?.status ? `HTTP ${error.response.status}` : error.code || 'connection/timeout');

        throw error;
    }
}

module.exports = {
    askOllama,
    MODEL,
};