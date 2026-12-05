// The Composer app root for the Python aiohttp app: one service that runs
// the Python web/proxy server and serves its index page.
import { appRoot } from '@prisma/composer';
import service from './service.mjs';

export default appRoot('pywspm', ({ provision }) => {
  provision(service);
});
