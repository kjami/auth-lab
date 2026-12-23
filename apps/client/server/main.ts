import { CLIENT_ORIGIN, listen } from '@auth-lab/shared';
import { createClient } from './app.ts';

listen(await createClient(), CLIENT_ORIGIN, 'Client app and labs');
