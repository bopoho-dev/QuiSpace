'use strict';
// Separate account and planner tables preserve the existing chat database.
module.exports = function({db,crypto,now,sha256,clean,readJson,json,rateAuth}) {
 db.exec(`CREATE TABLE IF NOT EXISTS qs_users(id TEXT PRIMARY KEY,name TEXT NOT NULL,role TEXT NOT NULL,code_hash TEXT NOT NULL UNIQUE,created_at INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS qs_sessions(token_hash TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES qs_users(id) ON DELETE CASCADE,expires_at INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS qs_links(parent_id TEXT NOT NULL REFERENCES qs_users(id),child_id TEXT NOT NULL REFERENCES qs_users(id),PRIMARY KEY(parent_id,child_id));
 CREATE TABLE IF NOT EXISTS qs_invites(hash TEXT PRIMARY KEY,parent_id TEXT NOT NULL REFERENCES qs_users(id),expires_at INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS qs_tasks(id TEXT PRIMARY KEY,owner_id TEXT NOT NULL REFERENCES qs_users(id),creator_id TEXT NOT NULL REFERENCES qs_users(id),visibility TEXT NOT NULL,kind TEXT NOT NULL,title TEXT NOT NULL,subject TEXT NOT NULL DEFAULT '',due TEXT,remind INTEGER NOT NULL DEFAULT 0,completed INTEGER NOT NULL DEFAULT 0,created_at INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS qs_tasks_owner ON qs_tasks(owner_id,visibility);
 CREATE TABLE IF NOT EXISTS qs_inbox_receipts(
  message_id TEXT NOT NULL, member_id TEXT NOT NULL, PRIMARY KEY(message_id,member_id)
 );
 CREATE TABLE IF NOT EXISTS qs_inbox_start(id INTEGER PRIMARY KEY CHECK(id=1), started_at INTEGER NOT NULL);`);
 db.prepare('INSERT OR IGNORE INTO qs_inbox_start VALUES(1,?)').run(now());
 const token=()=>crypto.randomBytes(32).toString('base64url');
 function session(req){const raw=String(req.headers['x-quispace-token']||'');if(raw.length<32||raw.length>100)return null;return db.prepare('SELECT u.id,u.name,u.role FROM qs_sessions s JOIN qs_users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?').get(sha256(raw),now());}
 function issue(user){const t=token();db.prepare('INSERT INTO qs_sessions VALUES(?,?,?)').run(sha256(t),user.id,now()+90*86400000);return t;}
 const api={handle,session,onCompleted:null};
 async function handle(req,res,route,method){
 if(!route.startsWith('/api/qs/'))return false;
 if(method==='POST'&&(route==='/api/qs/register'||route==='/api/qs/login')){
  if(!rateAuth(req)){json(res,429,{error:'Слишком много попыток. Попробуй позже.'});return true;}const b=await readJson(req);
  if(route.endsWith('register')){const name=clean(b.name,32),role=b.role;if(!name||!['parent','child'].includes(role)){json(res,400,{error:'Укажи имя и роль.'});return true;}const code=token(),id=crypto.randomUUID();db.prepare('INSERT INTO qs_users VALUES(?,?,?,?,?)').run(id,name,role,sha256(code),now());const user={id,name,role};json(res,201,{user,code,token:issue(user)});return true;}
  const code=String(b.code||'').trim();const user=db.prepare('SELECT id,name,role FROM qs_users WHERE code_hash=?').get(sha256(code));if(!user){json(res,401,{error:'Код профиля не найден.'});return true;}json(res,200,{user,token:issue(user)});return true;
 }
 const me=session(req);if(!me){json(res,401,{error:'Сначала войди в профиль QuiSpace.'});return true;}
 if(method==='GET'&&route==='/api/qs/me'){const children=me.role==='parent'?db.prepare('SELECT u.id,u.name FROM qs_links l JOIN qs_users u ON u.id=l.child_id WHERE l.parent_id=?').all(me.id):[];const parents=me.role==='child'?db.prepare('SELECT u.id,u.name FROM qs_links l JOIN qs_users u ON u.id=l.parent_id WHERE l.child_id=?').all(me.id):[];json(res,200,{user:me,children,parents});return true;}
 if(method==='POST'&&route==='/api/qs/invite'){if(me.role!=='parent'){json(res,403,{error:'Код создаёт родитель.'});return true;}const code=token();db.prepare('INSERT INTO qs_invites VALUES(?,?,?)').run(sha256(code),me.id,now()+86400000);json(res,200,{code});return true;}
 if(method==='POST'&&route==='/api/qs/link'){if(me.role!=='child'){json(res,403,{error:'Код вводит ребёнок.'});return true;}if(!rateAuth(req)){json(res,429,{error:'Слишком много попыток.'});return true;}const b=await readJson(req);const hash=sha256(String(b.code||'').trim());const invite=db.prepare('SELECT parent_id FROM qs_invites WHERE hash=? AND expires_at>?').get(hash,now());if(!invite){json(res,404,{error:'Код не найден или истёк.'});return true;}db.exec('BEGIN IMMEDIATE');try{db.prepare('DELETE FROM qs_invites WHERE hash=?').run(hash);db.prepare('INSERT OR IGNORE INTO qs_links VALUES(?,?)').run(invite.parent_id,me.id);db.exec('COMMIT');}catch(e){db.exec('ROLLBACK');throw e;}json(res,200,{ok:true});return true;}
 const childMatch=route.match(/^\/api\/qs\/children\/([a-f0-9-]+)\/tasks$/i);
 if(method==='GET'&&(route==='/api/qs/tasks'||childMatch)){
  let owner=me.id;
  if(childMatch){
   owner=childMatch[1];
   if(me.role!=='parent'||!db.prepare('SELECT 1 FROM qs_links WHERE parent_id=? AND child_id=?').get(me.id,owner)){
    json(res,404,{error:'Ребёнок не найден.'});return true;
   }
  }
  const items=db.prepare('SELECT * FROM qs_tasks WHERE owner_id=? ORDER BY completed,due IS NULL,due,created_at DESC,rowid ASC').all(owner);
  json(res,200,{items});return true;
 }
 if(method==='POST'&&route==='/api/qs/tasks/create'){
  const b=await readJson(req);
  const title=clean(b.title,180),subject=clean(b.subject,50),kind=b.kind==='event'?'event':'task',due=String(b.due||'');
  if(!title){json(res,400,{error:'Укажи название.'});return true;}
  if(b.childId){json(res,400,{error:'В планере можно создавать свои задачи. Ребёнку отправь поручение в личном чате.'});return true;}
  if(due&&!/^\d{4}-\d\d-\d\d(T\d\d:\d\d)?$/.test(due)){json(res,400,{error:'Некорректная дата.'});return true;}
  const id=crypto.randomUUID();
  db.prepare('INSERT INTO qs_tasks VALUES(?,?,?,?,?,?,?,?,?,?,?)').run(id,me.id,me.id,'private',kind,title,subject,due||null,b.remind?1:0,0,now());
  json(res,201,{id});return true;
 }
 if(method==='POST'&&route==='/api/qs/tasks/update'){
  const b=await readJson(req);
  const row=db.prepare('SELECT id FROM qs_tasks WHERE id=? AND owner_id=?').get(String(b.id||''),me.id);
  if(!row){json(res,404,{error:'Задача не найдена.'});return true;}
  const title=clean(b.title,180),subject=clean(b.subject,50),due=String(b.due||'');
  if(!title){json(res,400,{error:'Укажи название.'});return true;}
  if(due&&!/^\d{4}-\d\d-\d\d(T\d\d:\d\d)?$/.test(due)){json(res,400,{error:'Некорректная дата.'});return true;}
  db.prepare('UPDATE qs_tasks SET title=?,subject=?,due=?,kind=?,remind=? WHERE id=?').run(title,subject,due||null,b.kind==='event'?'event':'task',b.remind?1:0,row.id);
  json(res,200,{ok:true});return true;
 }
 if(method==='POST'&&route==='/api/qs/tasks/action'){const b=await readJson(req);const row=db.prepare('SELECT * FROM qs_tasks WHERE id=? AND owner_id=?').get(String(b.id||''),me.id);if(!row){json(res,404,{error:'Задача не найдена или её может изменить только владелец.'});return true;}if(b.action==='toggle'){
 const completed=typeof b.completed==='boolean'?Number(b.completed):row.completed?0:1;
 db.prepare('UPDATE qs_tasks SET completed=? WHERE id=?').run(completed,row.id);
 if(completed&&!row.completed)api.onCompleted?.(me.id);
 }else if(b.action==='delete')db.prepare('DELETE FROM qs_tasks WHERE id=?').run(row.id);else{json(res,400,{error:'Неизвестное действие.'});return true;}json(res,200,{ok:true});return true;}
 if(method==='POST'&&route==='/api/qs/logout'){const raw=String(req.headers['x-quispace-token']||'');db.prepare('DELETE FROM qs_sessions WHERE token_hash=?').run(sha256(raw));json(res,200,{ok:true});return true;}
 json(res,404,{error:'Маршрут не найден.'});return true;
 }
 return api;
};
