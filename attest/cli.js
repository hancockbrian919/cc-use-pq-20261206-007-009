import { createPrivateKey, createPublicKey } from 'node:crypto';
import { parseArgs } from 'node:util';
import { resolve } from 'node:path';
import { readRegistry } from '../perimeter/registry.js';
import { loadFile, loadJson } from '../service/files.js';
import { ControllerJournal } from './controller.js';
import { checkJob } from './wire.js';

const usage=[
  'node attest/cli.js --registry <file> --key <file> --database <file> --location <id> --plane <edge|border> --command <file> --verdict <verified|deviation|cleared|residual>',
  'node attest/cli.js --registry <file> --key <file> --database <file> --location <id> --plane <edge|border> --last <address>',
  'node attest/cli.js --registry <file> --location <id> --plane <edge|border> --command <file> --inspect',
].join('\n');

async function main() {
  const { values }=parseArgs({ options:{
    registry:{ type:'string' },key:{ type:'string' },database:{ type:'string' },location:{ type:'string' },
    plane:{ type:'string' },command:{ type:'string' },verdict:{ type:'string' },last:{ type:'string' },
    inspect:{ type:'boolean' },help:{ type:'boolean' },
  } });
  if (values.help) {
    console.log(usage);
    return;
  }
  if (!values.registry || !values.location || !values.plane ||
      [Boolean(values.inspect),Boolean(values.last),Boolean(values.verdict)].filter(Boolean).length!==1 ||
      (Boolean(values.command)===Boolean(values.last))) {
    throw new Error(usage);
  }
  const config=await loadJson(values.registry);
  const registry=readRegistry(config);
  const location=registry.locations.get(values.location);
  const controller=location?.controllers.get(values.plane);
  if (!controller) throw new Error('controller does not exist in this trusted registry');
  const packet=values.command?await loadJson(values.command,24*1024):null;
  if (packet) {
    const digest=checkJob(registry.issuer,packet);
    if (packet.body.controller!==controller.id || packet.body.location!==location.id ||
        packet.body.plane!==controller.plane) throw new Error('instruction targets another controller');
    if (values.inspect) {
      console.log(JSON.stringify({ digest, command:packet.body }));
      return;
    }
  }
  if (!values.key || !values.database ||
      [values.key,values.registry,values.command].filter(Boolean).some((file)=>resolve(file)===resolve(values.database))) {
    throw new Error(usage);
  }
  const privateKey=createPrivateKey(await loadFile(values.key,4096));
  if (!createPublicKey(privateKey).equals(controller.key)) throw new Error('key does not belong to this controller');
  const journal=new ControllerJournal({
    database:values.database,authority:registry.issuer,controller,location:location.id,privateKey,
  });
  try {
    const result=packet?journal.observe(packet,values.verdict,Date.now()):journal.last(values.last);
    console.log(JSON.stringify(result));
  } finally {
    journal.close();
  }
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode=1;
});
