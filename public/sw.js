'use strict';
self.addEventListener('push',event=>{
 let data={};
 try{data=event.data?.json()||{};}catch{}
 event.waitUntil(self.registration.showNotification(data.title||'QuiSpace',{
  body:data.body||'Открой QuiSpace.',icon:'/icon-192.png',badge:'/icon-192.png',
  silent:false,data:{url:data.url||'/'},tag:'quispace-'+Date.now()
 }));
});
self.addEventListener('notificationclick',event=>{
 event.notification.close();
 const target=new URL(event.notification.data?.url||'/',self.location.origin);
 if(target.origin!==self.location.origin)return;
 event.waitUntil((async()=>{
  const windows=await clients.matchAll({type:'window',includeUncontrolled:true});
  const client=windows.find(window=>new URL(window.url).origin===target.origin);
  if(client){await client.navigate(target.href);return client.focus();}
  return clients.openWindow(target.href);
 })());
});
