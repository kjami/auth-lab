import { fileURLToPath } from 'node:url';
import { IDP_ORIGIN, listen } from '@auth-lab/shared';
import { createIdp } from './app.ts';
import { openDatabase } from './db.ts';

listen(createIdp(openDatabase(fileURLToPath(new URL('../data/idp.db', import.meta.url)))), IDP_ORIGIN, 'Identity provider');
