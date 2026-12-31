// Reads a JSON list of events, or {"events": [...], "week": [...]}, on stdin, writes events.json encrypted with WALL_PASSWORD.
import { webcrypto as c } from 'node:crypto';
import { writeFileSync } from 'node:fs';
const pw = process.env.WALL_PASSWORD; if (!pw) throw new Error('WALL_PASSWORD is not set');
let s = ''; for await (const x of process.stdin) s += x;
const input = JSON.parse(s), list = Array.isArray(input) ? input : input.events, week = Array.isArray(input.week) ? input.week : []; if (!Array.isArray(list)) throw new Error('expected a list of events');
const b64 = u => Buffer.from(u).toString('base64'), salt = c.getRandomValues(new Uint8Array(16)), iv = c.getRandomValues(new Uint8Array(12));
const base = await c.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
const key = await c.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600000 }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
const text = JSON.stringify({ at: new Date().toISOString(), events: list, week });
const padded = text + ' '.repeat(4096 - text.length % 4096); // hides how much is planned
const ct = await c.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(padded));
writeFileSync(new URL('../events.json', import.meta.url), JSON.stringify({ salt: b64(salt), iv: b64(iv), ct: b64(new Uint8Array(ct)) }));
console.log('encrypted', list.length, 'events,', week.length, 'days');
