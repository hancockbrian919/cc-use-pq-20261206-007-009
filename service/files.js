import { open } from 'node:fs/promises';
import { readJson } from './contracts.js';

export async function loadFile(path,limit) {
  const handle=await open(path,'r');
  try {
    const stats=await handle.stat();
    if (!stats.isFile() || stats.size>limit) throw new Error('input is not a supported file');
    const buffer=Buffer.alloc(stats.size+1);
    let offset=0;
    while (offset<buffer.length) {
      const { bytesRead }=await handle.read(buffer,offset,buffer.length-offset,offset);
      if (!bytesRead) break;
      offset+=bytesRead;
    }
    if (stats.size!==offset) throw new Error('file size changed during read');
    return buffer.subarray(0,offset);
  } finally {
    await handle.close();
  }
}

export async function loadJson(path, limit = 4*1024*1024) {
  return readJson(await loadFile(path,limit));
}
