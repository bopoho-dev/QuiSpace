'use strict';

const webpush = require('web-push');

module.exports = function ({db, readJson, json, getSession, profileSession}) {
 const publicKey=process.env.VAPID_PUBLIC_KEY;
 const privateKey=process.env.VAPID_PRIVATE_KEY;
 const enabled=Boolean(publicKey&&privateKey);
 if(enabled)webpush.setVapidDetails('mailto:admin@quispace.app',publicKey,privateKey);
 db.exec(`CREATE TABLE IF NOT EXISTS push_devices(
  endpoint TEXT PRIMARY KEY, subscription TEXT NOT NULL, user_id TEXT, updated_at INTEGER NOT NULL
 );
 CREATE TABLE IF NOT EXISTS push_chats(
  endpoint TEXT NOT NULL REFERENCES push_devices(endpoint) ON DELETE CASCADE,
  member_id TEXT NOT NULL REFERENCES members(id) ON DELETE CASCADE,
  PRIMARY KEY(endpoint,member_id)
 );`);
 if(!db.prepare('PRAGMA table_info(push_chats)').all().some(column=>column.name==='muted')){
  db.exec('ALTER TABLE push_chats ADD COLUMN muted INTEGER NOT NULL DEFAULT 0');
 }

 async function send(rows, payload){
  if(!enabled)return;
  await Promise.allSettled(rows.map(async row=>{
   try{
    await webpush.sendNotification(JSON.parse(row.subscription),JSON.stringify(payload),{TTL:3600,timeout:10000});
   }catch(error){
    if(error.statusCode===404||error.statusCode===410)db.prepare('DELETE FROM push_devices WHERE endpoint=?').run(row.endpoint);
    else console.error('Push delivery failed',error.statusCode||error.message);
   }
  }));
 }
 function message(roomId,senderId){
  const rows=db.prepare(`SELECT DISTINCT d.endpoint,d.subscription FROM push_devices d
   JOIN push_chats c ON c.endpoint=d.endpoint JOIN members m ON m.id=c.member_id
   WHERE m.room_id=? AND m.id<>? AND m.left_at IS NULL AND c.muted=0`).all(roomId,senderId);
  void send(rows,{title:'Новое сообщение',body:'Открой QuiSpace, чтобы прочитать сообщение.',url:'/'});
 }
 function tasksAdded(userId,count,roomId){
  const rows=db.prepare(`SELECT d.endpoint,d.subscription FROM push_devices d WHERE d.user_id=?
   AND NOT EXISTS(SELECT 1 FROM push_chats c JOIN members m ON m.id=c.member_id
    WHERE c.endpoint=d.endpoint AND m.room_id=? AND c.muted=1)`).all(userId,roomId);
  void send(rows,{title:'Новые задачи',body:'В планере появились задачи: '+count+'.',url:'/?open=planner'});
 }
 function completed(userId){
  const rows=db.prepare(`SELECT DISTINCT d.endpoint,d.subscription FROM push_devices d
   JOIN qs_links l ON l.parent_id=d.user_id WHERE l.child_id=?`).all(userId);
  void send(rows,{title:'Задача выполнена',body:'Посмотри прогресс ребёнка в разделе «Семья».',url:'/?open=family'});
 }
 async function handle(req,res,route,method){
  if(route==='/api/push/key'&&method==='GET'){json(res,200,{publicKey:enabled?publicKey:null});return true;}
  if(!['/api/push/register','/api/push/unregister','/api/push/test'].includes(route)||method!=='POST')return false;
  const profile=profileSession(req);
  const chat=getSession(req);
  if(!profile&&!chat){json(res,401,{error:'Сначала войди в QuiSpace.'});return true;}
  if(!enabled){json(res,503,{error:'Уведомления временно недоступны.'});return true;}
  const b=await readJson(req);
  if(route==='/api/push/test'){
   const endpoint=String(b.endpoint||'');
   const device=db.prepare(`SELECT d.endpoint,d.subscription FROM push_devices d
    WHERE d.endpoint=? AND (d.user_id=? OR EXISTS(
     SELECT 1 FROM push_chats c WHERE c.endpoint=d.endpoint AND c.member_id=?
    ))`).get(endpoint,profile?.id||'',chat?.member_id||'');
   if(!device){json(res,404,{error:'Устройство не подключено. Включи уведомления снова.'});return true;}
   try{
    await webpush.sendNotification(JSON.parse(device.subscription),JSON.stringify({
     title:'Проверка QuiSpace',body:'Уведомления подключены.',url:'/'
    }),{TTL:3600,timeout:10000});
    json(res,200,{ok:true});
   }catch(error){
    if(error.statusCode===404||error.statusCode===410){
     db.prepare('DELETE FROM push_devices WHERE endpoint=?').run(endpoint);
     json(res,410,{error:'Подписка устарела. Включи уведомления снова.'});
    }else{
     console.error('Push test failed',error.statusCode||error.message);
     json(res,502,{error:'Служба уведомлений не приняла запрос. Проверь интернет и попробуй снова.'});
    }
   }
   return true;
  }
  if(route==='/api/push/unregister'){
   if(typeof b.endpoint==='string')db.prepare('DELETE FROM push_devices WHERE endpoint=? AND (user_id=? OR EXISTS(SELECT 1 FROM push_chats WHERE endpoint=push_devices.endpoint AND member_id=?))').run(b.endpoint,profile?.id||'',chat?.member_id||'');
   json(res,200,{ok:true});return true;
  }
  const sub=b.subscription;
  let url;
  try{url=new URL(sub.endpoint);}catch{json(res,400,{error:'Некорректная подписка.'});return true;}
  const allowed=['fcm.googleapis.com','updates.push.services.mozilla.com','web.push.apple.com','notify.windows.com'];
  if(url.protocol!=='https:'||url.username||url.password||!allowed.some(host=>url.hostname===host||url.hostname.endsWith('.'+host))||!sub.keys||typeof sub.keys.p256dh!=='string'||typeof sub.keys.auth!=='string'||JSON.stringify(sub).length>4000){
   json(res,400,{error:'Некорректная подписка.'});return true;
  }
  db.prepare(`INSERT INTO push_devices(endpoint,subscription,user_id,updated_at) VALUES(?,?,?,?)
   ON CONFLICT(endpoint) DO UPDATE SET subscription=excluded.subscription,user_id=excluded.user_id,updated_at=excluded.updated_at`)
   .run(sub.endpoint,JSON.stringify(sub),profile?.id||null,Date.now());
  if(chat)db.prepare(`INSERT INTO push_chats(endpoint,member_id,muted) VALUES(?,?,?)
   ON CONFLICT(endpoint,member_id) DO UPDATE SET muted=excluded.muted`).run(sub.endpoint,chat.member_id,b.muted?1:0);
  json(res,200,{ok:true});return true;
 }
 return {handle,message,completed,tasksAdded};
};
