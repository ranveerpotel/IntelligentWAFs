'use strict';

const { createLogger, format, transports } = require('winston');
const { combine, timestamp, json, errors } = format;
const config = require('../config');

const logger = createLogger({
  level: config.logLevel,
  format: combine(
    errors({ stack: true }),
    timestamp(),
    json()
  ),
  defaultMeta: { service: 'waap-proxy' },
  transports: [new transports.Console()],
});

module.exports = logger;
