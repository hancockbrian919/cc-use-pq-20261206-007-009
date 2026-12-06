import { createPrivateKey } from 'node:crypto';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { createDesk } from './desk.js';
import { loadFile, loadJson } from './files.js';
import { serve } from './http.js';
import { verifyClearance } from '../query/closure.js';
import { verifyArchive } from '../query/verify.js';

const help=[
  'node service/main.js --registry <file> --issuer <file> --database <file> [--port 8080]',
  'node service/main.js --registry <file> --verify <certificate>',
].join('\n');

async function main() {
  const { values }=parseArgs({ options:{
    registry:{ type:'string' },issuer:{ type:'string' },database:{ type:'string' },verify:{ type:'string' },
    port:{ type:'string',default:'8080' },help:{ type:'boolean' },
  } });
  if (values.help) {
    console.log(help);
    return;
  }
  if (!values.registry) throw new Error(help);
  const config=await loadJson(values.registry);
  if (values.verify) {
    if (values.issuer || values.database) throw new Error(help);
    const packet=await loadJson(values.verify,256*1024);
    const verified=packet?.body?.type==='clearance'?verifyClearance(config,packet):verifyArchive(config,packet);
    console.log(JSON.stringify(verified));
    return;
  }
  if (!values.issuer || !values.database || !/^(0|[1-9][0-9]{0,4})$/.test(values.port) || Number(values.port)>65535) {
    throw new Error(help);
  }
  if ([values.issuer,values.registry].some((path) => resolve(path)===resolve(values.database))) {
    throw new Error('database path overlaps a configuration input');
  }
  const issuer=createPrivateKey(await loadFile(values.issuer,4096));
  const desk=createDesk({ config,issuer,database:values.database });
  const server=serve(desk);
  try {
    await new Promise((resolve,reject) => {
      server.once('error',reject);
      server.listen(Number(values.port),'127.0.0.1',resolve);
    });
  } catch (error) {
    desk.close();
    throw error;
  }
  server.once('close',()=>desk.close());
  for (const signal of ['SIGINT','SIGTERM']) process.once(signal,()=>server.close());
  console.log(JSON.stringify({ host:'127.0.0.1',port:server.address().port }));
}

main().catch((error)=>{
  console.error(error.message);
  process.exitCode=1;
});
