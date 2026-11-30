#!/usr/bin/env node

import { runCli } from '../src/cli.js';

runCli().catch((err) => {
  console.error(`Error: ${err.message || err}`);
  process.exit(1);
});
