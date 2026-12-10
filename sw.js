const CACHE='energie-maurice-v011-1';
const ROOT=new URL('./',self.registration.scope).href;
const PAGE=new URL('index.html',ROOT).href;
const ASSETS=['manifest.webmanifest','icon-180.png','icon-192.png','icon-512.png'].map(p=>new URL(p,ROOT).href);
self.addEventListener('install',event=>event.waitUntil((async()=>{
 const cache=await caches.open(CACHE);
 const response=await fetch(PAGE,{cache:'reload'});
 if(!response.ok)throw Error('Application unavailable');
 await cache.put(PAGE,response);
 // Icons are optional for offline use. A failed icon must not block an update.
 await Promise.allSettled(ASSETS.map(async url=>{const r=await fetch(url,{cache:'reload'});if(r.ok)await cache.put(url,r)}));
 await self.skipWaiting();
})()));
self.addEventListener('activate',event=>event.waitUntil((async()=>{
 const keys=await caches.keys();
 await Promise.all(keys.filter(k=>k.startsWith('energie-maurice-')&&k!==CACHE).map(k=>caches.delete(k)));
 await self.clients.claim();
})()));
self.addEventListener('fetch',event=>{
 const r=event.request,u=new URL(r.url);
 if(r.method!=='GET'||u.origin!==self.location.origin||!u.href.startsWith(ROOT))return;
 const isPage=r.mode==='navigate'&&(u.pathname===new URL(ROOT).pathname||u.pathname===new URL(PAGE).pathname);
 if(isPage){event.respondWith((async()=>{
  try{
   const response=await fetch(r,{cache:'no-store'});
   if(response.ok){try{const cache=await caches.open(CACHE);await cache.put(PAGE,response.clone())}catch{}}
   return response;
  }catch{const saved=await (await caches.open(CACHE)).match(PAGE);return saved||Response.error()}
 })());return}
 if(ASSETS.includes(u.href)){event.respondWith((async()=>{
  try{const response=await fetch(r,{cache:'no-cache'});if(response.ok){try{await (await caches.open(CACHE)).put(u.href,response.clone())}catch{}}return response}
  catch{return await (await caches.open(CACHE)).match(u.href)||Response.error()}
 })())}
});
