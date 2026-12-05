// The app's one service: a plain process that runs the built Python app.
// The Python server binds the port itself from the PORT variable, on 0.0.0.0.
import nodeBuild from '@prisma/composer/node';
import { compute } from '@prisma/composer-prisma-cloud';

export default compute({
  name: 'web',
  deps: {},
  build: nodeBuild({
    module: import.meta.url,
    dir: './dist',
    entry: './server.mjs',
  }),
});
