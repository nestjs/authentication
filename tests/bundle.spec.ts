/** Bundled apps have no `node_modules`: a peer that the bundler cannot see in the code is missing at runtime. */
import { fileURLToPath } from 'node:url';
import { build, type Rolldown } from 'vite';

it('imports the optional peers in a way bundlers can follow', async () => {
  const { output } = (await build({
    configFile: false,
    logLevel: 'silent',
    build: {
      write: false,
      ssr: fileURLToPath(new URL('../lib/utils/transport-errors.util.ts', import.meta.url)),
      rolldownOptions: { external: /^@nestjs\// },
    },
  })) as Rolldown.RolldownOutput;

  expect(output[0].dynamicImports.sort()).toEqual(['@nestjs/microservices', '@nestjs/websockets']);
});
