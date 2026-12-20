'use strict';

// A community groups encrypted room invitations. Only its members can fetch them.
module.exports=function({db,crypto,now,sha256,clean,readJson,json,profileSession,getSession,rateAuth}){
 db.exec(`
 CREATE TABLE IF NOT EXISTS qs_communities(
  id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES qs_users(id),
  title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', accent TEXT NOT NULL,
  invite_hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL
 );
 CREATE TABLE IF NOT EXISTS qs_community_members(
  community_id TEXT NOT NULL REFERENCES qs_communities(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES qs_users(id) ON DELETE CASCADE,
  role TEXT NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY(community_id,user_id)
 );
 CREATE TABLE IF NOT EXISTS qs_community_rooms(
  community_id TEXT NOT NULL REFERENCES qs_communities(id) ON DELETE CASCADE,
  room_id TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
  iv TEXT NOT NULL, ciphertext TEXT NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY(community_id,room_id)
 );`);
 const membership=(id,user)=>db.prepare('SELECT role FROM qs_community_members WHERE community_id=? AND user_id=?').get(id,user);
 const validId=id=>typeof id==='string'&&/^[a-f0-9-]{36}$/i.test(id);
 async function handle(req,res,route,method){
  if(!route.startsWith('/api/spaces/'))return false;
  const me=profileSession(req);
  if(!me){json(res,401,{error:'Войди в профиль QuiSpace.'});return true;}
  if(method==='GET'&&route==='/api/spaces/list'){
   const items=db.prepare(`SELECT c.id,c.title,c.description,c.accent,m.role
    FROM qs_communities c JOIN qs_community_members m ON m.community_id=c.id
    WHERE m.user_id=? ORDER BY c.created_at DESC`).all(me.id);
   json(res,200,{items});return true;
  }
  if(method==='POST'&&route==='/api/spaces/create'){
   const b=await readJson(req);
   const title=clean(b.title,60),description=clean(b.description,180),accent=String(b.accent||'#7063da');
   if(!title||!/^#[0-9a-f]{6}$/i.test(accent)){json(res,400,{error:'Укажи название и цвет сообщества.'});return true;}
   const id=crypto.randomUUID(),code=crypto.randomBytes(32).toString('base64url'),t=now();
   db.exec('BEGIN IMMEDIATE');
   try{
    db.prepare('INSERT INTO qs_communities VALUES(?,?,?,?,?,?,?)').run(id,me.id,title,description,accent.toLowerCase(),sha256(code),t);
    db.prepare('INSERT INTO qs_community_members VALUES(?,?,?,?)').run(id,me.id,'owner',t);
    db.exec('COMMIT');
   }catch(e){db.exec('ROLLBACK');throw e;}
   json(res,201,{id,code});return true;
  }
  if(method==='POST'&&route==='/api/spaces/join'){
   if(!rateAuth(req)){json(res,429,{error:'Слишком много попыток. Попробуй позже.'});return true;}
   const b=await readJson(req),code=String(b.code||'').trim();
   if(code.length<32||code.length>100){json(res,400,{error:'Проверь код приглашения.'});return true;}
   const space=db.prepare('SELECT id FROM qs_communities WHERE invite_hash=?').get(sha256(code));
   if(!space||(b.expectedId&&space.id!==b.expectedId)){json(res,404,{error:'Сообщество не найдено. Проверь код.'});return true;}
   db.prepare('INSERT OR IGNORE INTO qs_community_members VALUES(?,?,?,?)').run(space.id,me.id,'member',now());
   json(res,200,{id:space.id});return true;
  }
  if(method==='GET'&&route==='/api/spaces/rooms'){
   const id=new URL(req.url,'http://localhost').searchParams.get('id');
   if(!validId(id)||!membership(id,me.id)){json(res,404,{error:'Сообщество не найдено.'});return true;}
   const space=db.prepare('SELECT id,title,description,accent FROM qs_communities WHERE id=?').get(id);
   const members=db.prepare(`SELECT u.id,u.name,m.role,c.username FROM qs_community_members m
    JOIN qs_users u ON u.id=m.user_id LEFT JOIN qs_credentials c ON c.user_id=u.id WHERE m.community_id=? ORDER BY m.created_at`).all(id);
   const rooms=db.prepare(`SELECT r.id,r.title,r.kind,s.iv,s.ciphertext FROM qs_community_rooms s
    JOIN rooms r ON r.id=s.room_id WHERE s.community_id=? ORDER BY s.created_at`).all(id);
   json(res,200,{space,members,rooms,role:membership(id,me.id).role});return true;
  }
  if(method==='POST'&&route==='/api/spaces/rooms/add'){
   const b=await readJson(req);
   if(!validId(b.id)||!['owner','admin'].includes(membership(b.id,me.id)?.role)){json(res,403,{error:'Добавлять разделы может администратор сообщества.'});return true;}
   const chat=getSession(req),bearer=String(req.headers.authorization||'').match(/^Bearer (\S+)$/i)?.[1];
   if(!chat||!bearer||sha256(bearer)!==chat.token_hash){json(res,401,{error:'Войди в созданный чат.'});return true;}
   const room=db.prepare('SELECT kind,creator_id FROM rooms WHERE id=?').get(chat.room_id);
   if(!room||room.creator_id!==chat.member_id||!['group','channel'].includes(room.kind)){
    json(res,403,{error:'Добавить можно только свою группу или канал.'});return true;
   }
   if(typeof b.iv!=='string'||!/^[A-Za-z0-9+/]+={0,2}$/.test(b.iv)||b.iv.length>40||
      typeof b.ciphertext!=='string'||!/^[A-Za-z0-9+/]+={0,2}$/.test(b.ciphertext)||b.ciphertext.length>3000){
    json(res,400,{error:'Не удалось сохранить приглашение.'});return true;
   }
   db.prepare('INSERT OR IGNORE INTO qs_community_rooms VALUES(?,?,?,?,?)').run(b.id,chat.room_id,b.iv,b.ciphertext,now());
   json(res,200,{ok:true});return true;
  }
  if(method==='POST'&&route==='/api/spaces/member/role'){
   const b=await readJson(req);
   if(!validId(b.id)||membership(b.id,me.id)?.role!=='owner'){json(res,403,{error:'Назначать администраторов может владелец.'});return true;}
   if(!validId(b.userId)||b.userId===me.id||!['member','admin'].includes(b.role)){
    json(res,400,{error:'Не удалось изменить роль.'});return true;
   }
   const result=db.prepare("UPDATE qs_community_members SET role=? WHERE community_id=? AND user_id=? AND role<>'owner'").run(b.role,b.id,b.userId);
   if(!result.changes){json(res,404,{error:'Участник не найден.'});return true;}
   json(res,200,{ok:true});return true;
  }
  if(method==='POST'&&route==='/api/spaces/update'){
   const b=await readJson(req);
   if(!validId(b.id)||!['owner','admin'].includes(membership(b.id,me.id)?.role)){json(res,403,{error:'Изменять настройки может администратор.'});return true;}
   const title=clean(b.title,60),description=clean(b.description,180),accent=String(b.accent||'');
   if(!title||!/^#[0-9a-f]{6}$/i.test(accent)){json(res,400,{error:'Укажи название и цвет.'});return true;}
   db.prepare('UPDATE qs_communities SET title=?,description=?,accent=? WHERE id=?').run(title,description,accent.toLowerCase(),b.id);
   json(res,200,{ok:true});return true;
  }
  json(res,404,{error:'Раздел не найден.'});return true;
 }
 return {handle};
};
