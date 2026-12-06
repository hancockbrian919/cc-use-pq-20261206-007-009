import { createServer } from 'node:http';
import { invalid, readJson, RequestProblem } from './contracts.js';

const id = '([A-Za-z0-9][A-Za-z0-9_-]{0,63})';
const loc = '/v1/locations/' + id;
const collection = loc + '/grants';
const grant = collection + '/' + id;
const maximum = 24 * 1024;

function route(verb,path,run,paged=false) {
  return { verb, pattern:new RegExp('^'+path+'$'), run,paged };
}

const once = (reply) => [reply.repeated?200:201,reply];
const read = (reply) => [200,reply];

const routes = [
  route('POST',collection,(desk,auth,[location],input) => once(desk.request(auth,location,input))),
  route('GET',collection,(desk,auth,[location],{ after,limit }) => read(desk.grants(auth,location,after,limit)),true),
  route('GET',grant,(desk,auth,[location,id]) => read(desk.inspect(auth,location,id))),
  route('POST',grant+'/(approve|decline|revoke|release)',(desk,auth,[location,id,kind],input) =>
    once(desk.act(auth,location,id,kind,input))),
  route('POST',grant+'/decision',(desk,auth,[location,id],input) => read(desk.decision(auth,location,id,input))),
  route('POST',grant+'/proof',(desk,auth,[location,id],input) => read(desk.proof(auth,location,id,input))),
  route('GET',grant+'/clearance',(desk,auth,[location,id]) => read(desk.clearance(auth,location,id))),
  route('GET',loc+'/pool',(desk,auth,[location]) => read(desk.pool(auth,location))),
  route('GET',grant+'/commands/(edge|border)',(desk,auth,[location,id,plane]) => read(desk.commands(auth,location,id,plane))),
  route('GET',grant+'/evidence/(edge|border)',(desk,auth,[location,id,plane],{ after,limit }) =>
    read(desk.evidence(auth,location,id,plane,after,limit)),true),
  route('GET',loc+'/work',(desk,auth,[location],{ after,limit }) => read(desk.jobs(auth,location,after,limit)),true),
  route('GET',loc+'/work/'+id,(desk,auth,[location,id]) => read(desk.job(auth,location,id))),
  route('POST',loc+'/observations',(desk,auth,[location],input) => once(desk.report(auth,location,input))),
  route('GET',loc+'/events',(desk,auth,[location],{ after,limit }) => read(desk.events(auth,location,null,after,limit)),true),
  route('GET',grant+'/events',(desk,auth,[location,id],{ after,limit }) => read(desk.events(auth,location,id,after,limit)),true),

  // Control-side loss, alternative clearance and custody workflow.
  route('POST',loc+'/control-outages',(desk,auth,[location],input) => once(desk.outage(auth,location,input))),
  route('GET',loc+'/control-outages',(desk,auth,[location],{ after,limit }) => read(desk.outages(auth,location,after,limit)),true),
  route('POST',loc+'/custodies',(desk,auth,[location],input) => once(desk.custody(auth,location,input))),
  route('GET',loc+'/custodies',(desk,auth,[location],{ after,limit }) => read(desk.custodies(auth,location,after,limit)),true),
  route('POST',loc+'/alt-evidence',(desk,auth,[location],input) => once(desk.altEvidence(auth,location,input))),
  route('POST',grant+'/alternative',(desk,auth,[location,id],input) =>
    once(desk.altEvidenceForGrant(auth,location,id,input))),
  route('GET',grant+'/alternative',(desk,auth,[location,id],{ after,limit }) =>
    read(desk.alternativeTrail(auth,location,id,after,limit)),true),
  route('POST',grant+'/alternative/accept',(desk,auth,[location,id],input) =>
    once(desk.acceptAlternative(auth,location,id,input))),
  route('POST',grant+'/config-changes',(desk,auth,[location,id],input) =>
    once(desk.configChange(auth,location,id,input))),
  route('POST',loc+'/late-reports',(desk,auth,[location],input) => once(desk.lateReport(auth,location,input))),
  route('GET',loc+'/late-reports',(desk,auth,[location],{ after,limit }) =>
    read(desk.lateReports(auth,location,after,limit)),true),

  // Vocabulary aliases for the same loss-of-contact workflow operations.
  route('POST',loc+'/outages',(desk,auth,[location],input) => once(desk.outage(auth,location,input))),
  route('GET',loc+'/outages',(desk,auth,[location],{ after,limit }) =>
    read(desk.outages(auth,location,after,limit)),true),
  route('POST',loc+'/loss-of-contact',(desk,auth,[location],input) => once(desk.outage(auth,location,input))),
  route('POST',loc+'/custody',(desk,auth,[location],input) => once(desk.custody(auth,location,input))),
  route('GET',loc+'/custody',(desk,auth,[location],{ after,limit }) =>
    read(desk.custodies(auth,location,after,limit)),true),
  route('POST',loc+'/alternative-clearance',(desk,auth,[location],input) =>
    once(desk.altEvidence(auth,location,input))),
  route('POST',grant+'/alternative-accept',(desk,auth,[location,id],input) =>
    once(desk.acceptAlternative(auth,location,id,input))),
  route('POST',grant+'/configuration-changes',(desk,auth,[location,id],input) =>
    once(desk.configChange(auth,location,id,input))),
  route('POST',loc+'/late-report',(desk,auth,[location],input) => once(desk.lateReport(auth,location,input))),
  route('GET',loc+'/late-report',(desk,auth,[location],{ after,limit }) =>
    read(desk.lateReports(auth,location,after,limit)),true),
];

function extractTarget(url) {
  if (!url || url.length>2048 || !/^\/[A-Za-z0-9_/-]+(?:\?[^#]*)?$/.test(url)) invalid('invalid request target');
  const mark=url.indexOf('?');
  return { path:mark<0?url:url.slice(0,mark), params:new URLSearchParams(mark<0?'':url.slice(mark+1)) };
}

function pagination(params) {
  const result={ after:0, limit:25 };
  const seen=new Set();
  for (const [name,value] of params) {
    if (!Object.hasOwn(result,name) || seen.has(name) || !/^(0|[1-9][0-9]{0,15})$/.test(value)) {
      invalid('invalid or repeated pagination parameter');
    }
    result[name]=Number(value);
    seen.add(name);
  }
  return result;
}

const tooLarge=() => new RequestProblem(413,'body_too_large','JSON body exceeds the supported size');

async function readBody(request) {
  if (!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(request.headers['content-type']??'') ||
      request.headers['content-encoding']) {
    throw new RequestProblem(415,'unsupported_type','send uncompressed UTF-8 JSON');
  }
  if (Number(request.headers['content-length'])>maximum) throw tooLarge();
  const payload=await new Promise((resolve,reject) => {
    const chunks=[];
    let size=0;
    request.on('data',(chunk) => {
      size+=chunk.length;
      if (size>maximum) reject(tooLarge());
      else chunks.push(chunk);
    });
    request.once('end',() => {
      if (size<=maximum) resolve(Buffer.concat(chunks,size));
    });
    request.once('aborted',() => reject(new RequestProblem(400,'body_aborted','incomplete body')));
    request.once('error',reject);
  });
  return readJson(payload);
}

function send(response,status,data,additional={}) {
  if (response.destroyed) return;
  const body=Buffer.from(JSON.stringify(data));
  response.writeHead(status,{
    'content-type':'application/json; charset=utf-8',
    'content-length':body.length,
    'cache-control':'no-store',
    'x-content-type-options':'nosniff',
    ...additional,
  });
  response.end(body);
}

async function dispatch(desk,request,response) {
  const { path,params }=extractTarget(request.url);
  const candidates=routes.map((entry) => ({ entry,match:entry.pattern.exec(path) })).filter(({ match }) => match);
  if (!candidates.length) return send(response,404,{ error:'unknown_route' },{ connection:'close' });
  const selected=candidates.find(({ entry }) => entry.verb===request.method);
  if (!selected) return send(response,405,{ error:'method_not_allowed' },{
    allow:candidates.map(({ entry }) => entry.verb).join(', '),connection:'close',
  });
  const { entry,match }=selected;
  if (params.size && !entry.paged) invalid('query arguments are not accepted');
  if (entry.verb==='GET' && (request.headers['transfer-encoding'] || Number(request.headers['content-length']))) {
    invalid('GET does not accept a body');
  }
  const data=entry.verb==='POST'?await readBody(request):entry.paged?pagination(params):undefined;
  const [status,result]=entry.run(desk,request.headers.authorization,match.slice(1),data);
  send(response,status,result);
}

export function serve(desk,onError=console.error) {
  const server=createServer({
    maxHeaderSize:4096,requestTimeout:10000,headersTimeout:5000,connectionsCheckingInterval:1000,
  },(request,response) => {
    dispatch(desk,request,response).catch((error) => {
      if (error instanceof RequestProblem) {
        const headers=request.complete?{}:{ connection:'close' };
        if (error.status===503) headers['retry-after']='1';
        send(response,error.status,{ error:error.code, detail:error.message,...error.details },headers);
      } else {
        onError(error);
        send(response,500,{ error:'internal_error' },{ connection:'close' });
      }
    });
  });
  server.maxConnections=128;
  server.maxRequestsPerSocket=128;
  return server;
}
