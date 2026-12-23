import { spawn } from 'node:child_process';

/** Runs each app as its own process, as they would be in real life. Ctrl+C stops them all. */
const watch = process.argv.includes('--watch') ? ['--watch'] : [];
const apps = ['apps/idp/src/main.ts', 'apps/client/server/main.ts'];
const children = apps.map((entry) => spawn(process.execPath, [...watch, entry], { stdio: 'inherit' }));
const stop = () => children.forEach((child) => child.kill());
for (const signal of ['SIGINT', 'SIGTERM'] as const) process.on(signal, stop);
for (const child of children) child.on('exit', (code) => { if (code) process.exitCode = code; stop(); });
