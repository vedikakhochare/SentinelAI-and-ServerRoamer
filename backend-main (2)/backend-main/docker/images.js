'use strict';

const Docker = require('dockerode');
const docker = new Docker();

async function resolveImage(role, override) {
  const images = await docker.listImages();

  const candidates = role === 'scanner'
    ? ['sentinelai-scanner:latest']
    : ['node:20-alpine'];

  const reference = override || candidates.find(name =>
    images.some(image => (image.RepoTags || []).includes(name))
  );

  if (!reference) {
    throw new Error(
      `Required Docker image for ${role} not found. ` +
      `Expected: ${candidates.join(', ')}`
    );
  }

  const image = await docker.getImage(reference).inspect();

  if (!image.Id || !/^sha256:[a-f0-9]{64}$/i.test(image.Id)) {
    throw new Error(`Invalid Docker image ID for ${role}`);
  }

  return image.Id;
}

module.exports = { resolveImage };