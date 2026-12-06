export function bind(server) {
  return new Promise((resolve,reject) => {
    server.once('error',reject);
    server.listen(0,'127.0.0.1',() => resolve('http://127.0.0.1:'+server.address().port));
  });
}
export function disconnect(server) {
  return new Promise((resolve,reject) => {
    server.close((error) => error?reject(error):resolve());
    server.closeAllConnections();
  });
}
export function venueApi(origin) {
  return async (path,auth,body) => {
    const response=await fetch(origin+path,{
      headers:{ ...(auth&&{ authorization:auth }),...(body!==undefined&&{ 'content-type':'application/json' }) },
      method:body===undefined?'GET':'POST',
      body:body===undefined?undefined:JSON.stringify(body),
    });
    return { status:response.status, headers:response.headers, data:await response.json() };
  };
}
