import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { hash } from '../service/contracts.js';

export const time=1_796_000_000_000;
export const tasting='tasting';
export const kitchen='kitchen';

function spki(key) {
  return key.export({ format:'der',type:'spki' }).toString('base64url');
}

export function localVenue() {
  const authority=generateKeyPairSync('ed25519');
  const secrets=new Map();
  const keys=new Map();
  function bearer(id) {
    const token=randomBytes(24).toString('base64url');
    secrets.set(id,'Bearer '+token);
    return hash(token);
  }
  const wardenKey=generateKeyPairSync('ed25519');
  keys.set('warden',wardenKey);
  const locations=[tasting,kitchen].map((id,index) => ({
    id,cidr:'10.42.'+index+'.0/30',spareSlots:[2],
    purposes:[
      { id:'present',services:['slides','schedule'],maxDuration:60_000 },
      { id:'assist',services:['schedule'],maxDuration:5_000 },
    ],
    controllers:Object.fromEntries(['edge','border'].map((plane) => {
      const identity=id+'-'+plane;
      const key=generateKeyPairSync('ed25519');
      keys.set(identity,key);
      return [plane,{ id:identity,key:spki(key.publicKey),tokenHash:bearer(identity) }];
    })),
  }));
  const principalDefs=[
    ['organizer','dispatcher',[tasting,kitchen],null],
    ['lead','approver',[tasting,kitchen],null],
    ['reviewer','auditor',[tasting,kitchen],null],
    ['presenter','participant',[tasting,kitchen],null],
    ['partner','participant',[tasting,kitchen],null],
    ['visitor','participant',[kitchen],null],
    // Independent qualified isolation duty officer: separate signing key and bearer.
    ['warden','verifier',[tasting,kitchen],spki(wardenKey.publicKey)],
  ];
  const principals=principalDefs.map(([id,role,locIds,key]) => ({
    id,role,locations:locIds,tokenHash:bearer(id),...(key?{ key }:{}),
  }));
  const services=[
    { id:'slides',address:'10.21.3.12',port:8443 },
    { id:'schedule',address:'10.21.3.13',port:8443 },
    { id:'management',address:'10.21.3.14',port:22 },
  ];
  return {
    config:{ version:1,issuer:spki(authority.publicKey),clockSkewMs:1000,locations,services,principals },
    authority,
    auth:(id) => secrets.get(id),
    key:(id) => keys.get(id),
    warden:{ id:'warden', key:wardenKey },
    slides:{ address:services[0].address,port:services[0].port },
    schedule:{ address:services[1].address,port:services[1].port },
    management:{ address:services[2].address,port:services[2].port },
  };
}
