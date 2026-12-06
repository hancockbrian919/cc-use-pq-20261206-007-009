import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';

const directories=['admission','perimeter','attest','query','ledger','service','scripts','samples','tests'];
for (const directory of directories) {
  for (const file of readdirSync(directory).filter((name)=>name.endsWith('.js'))) {
    const result=spawnSync(process.execPath,['--check',join(directory,file)],{ stdio:'inherit' });
    if (result.status!==0) throw new Error('syntax validation failed for '+file);
  }
}
console.log('JavaScript syntax validated');
