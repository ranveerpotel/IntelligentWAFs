'use strict';

const Redis = require('ioredis');
const config = require('../config');
const logger = require('../utils/logger');

let client;

function getClient() {
  if (!client) {
    client = new Redis(config.redis.url, {
      lazyConnect: false,
      maxRetriesPerRequest: 3,
      retryStrategy: (times) => Math.min(times * 100, 3000),
      reconnectOnError: (err) => {
        const targetErrors = ['READONLY', 'ECONNRESET'];
        return targetErrors.some((e) => err.message.includes(e));
      },
    });

    client.on('error', (err) => logger.error('Redis error', { err: err.message }));
    client.on('connect', () => logger.info('Redis connected'));
    client.on('reconnecting', () => logger.warn('Redis reconnecting'));
  }
  return client;
}

async function ping() {
  return getClient().ping();
}

module.exports = { getClient, ping };
