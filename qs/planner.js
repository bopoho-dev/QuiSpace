'use strict';
// Separate account and planner tables preserve the existing chat database.
module.exports = function({db,crypto,now,sha256,clean,readJson,json,rateAuth,getSession}) {
 db.exec(`CREATE TABLE IF NOT EXISTS qs_users(id TEXT PRIMARY KEY,name TEXT NOT NULL,role TEXT NOT NULL,code_hash TEXT NOT NULL UNIQUE,created_at INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS qs_credentials(
  user_id TEXT PRIMARY KEY REFERENCES qs_users(id) ON DELETE CASCADE,
  username TEXT NOT NULL UNIQUE, salt TEXT NOT NULL, password_hash TEXT NOT NULL,
  recovery_hash TEXT NOT NULL UNIQUE
 );
 CREATE TABLE IF NOT EXISTS qs_user_vault(
  user_id TEXT PRIMARY KEY REFERENCES qs_users(id) ON DELETE CASCADE,
  password_iv TEXT NOT NULL,password_ciphertext TEXT NOT NULL,
  recovery_iv TEXT NOT NULL,recovery_ciphertext TEXT NOT NULL
 );
 CREATE TABLE IF NOT EXISTS qs_vault_items(
  user_id TEXT NOT NULL REFERENCES qs_users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,object_id TEXT NOT NULL,iv TEXT NOT NULL,ciphertext TEXT NOT NULL,
  PRIMARY KEY(user_id,kind,object_id)
 );
 CREATE TABLE IF NOT EXISTS qs_profile_settings(user_id TEXT PRIMARY KEY REFERENCES qs_users(id) ON DELETE CASCADE, bio TEXT NOT NULL DEFAULT '', accent TEXT NOT NULL DEFAULT '#7063da', avatar TEXT NOT NULL DEFAULT '');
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
 const api={handle,session,onCompleted:null,onCredentialsReset:null,onProfileChanged:null};
 const credentialFailures=new Map();
 function accountLocked(username){
  const item=credentialFailures.get(username);
  if(!item)return false;
  if(now()-item.start>15*60*1000){credentialFailures.delete(username);return false;}
  return item.count>=12;
 }
 function recordFailure(username){
  if(credentialFailures.size>10000){
   const cutoff=now()-15*60*1000;
   for(const [key,value] of credentialFailures)if(value.start<cutoff)credentialFailures.delete(key);
   if(credentialFailures.size>10000)credentialFailures.delete(credentialFailures.keys().next().value);
  }
  const item=credentialFailures.get(username)||{start:now(),count:0};
  item.count++;credentialFailures.set(username,item);
 }
 const passwordHash=(password,salt)=>new Promise((resolve,reject)=>{
  crypto.scrypt(password,salt,64,{N:16384,r:8,p:1,maxmem:64*1024*1024},(err,key)=>err?reject(err):resolve(key.toString('hex')));
 });
 const validUsername=value=>typeof value==='string'&&/^[a-zA-Z0-9_]{3,30}$/.test(value);
 const validPassword=value=>typeof value==='string'&&value.length>=10&&Buffer.byteLength(value,'utf8')<=256;
 const validWrapped=value=>value&&typeof value.iv==='string'&&/^[A-Za-z0-9+/]+={0,2}$/.test(value.iv)&&value.iv.length<=40&&
  typeof value.ciphertext==='string'&&/^[A-Za-z0-9+/]+={0,2}$/.test(value.ciphertext)&&value.ciphertext.length<=4000;
 const safeEqual=(a,b)=>{
  if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;
  return crypto.timingSafeEqual(Buffer.from(a),Buffer.from(b));
 };
 async function handle(req,res,route,method){
 if(!route.startsWith('/api/qs/'))return false;
 if(method==='POST'&&['/api/qs/account/register','/api/qs/account/login','/api/qs/account/recover','/api/qs/account/recovery/prepare'].includes(route)){
  if(!rateAuth(req)){json(res,429,{error:'Слишком много попыток. Попробуй позже.'});return true;}
  const b=await readJson(req);
  if(!validUsername(b.username)){json(res,400,{error:'Логин: 3–30 латинских букв, цифр или знаков _.'});return true;}
  const username=b.username.toLowerCase();
  if(!route.endsWith('/register')&&accountLocked(username)){json(res,429,{error:'Слишком много попыток. Попробуй позже.'});return true;}
  if(route.endsWith('/register')){
   const name=clean(b.name,32),role=b.role;
   if(!name||!['parent','child','teacher','member'].includes(role)||!validPassword(b.password)){
    json(res,400,{error:'Укажи имя, роль и пароль длиной от 10 символов.'});return true;
   }
   if(db.prepare('SELECT 1 FROM qs_credentials WHERE username=?').get(username)){
    json(res,409,{error:'Этот логин уже занят.'});return true;
   }
   const id=crypto.randomUUID(),legacyCode=token(),recovery=token(),salt=crypto.randomBytes(16).toString('hex');
   const hash=await passwordHash(b.password,salt);
   try{
    db.exec('BEGIN IMMEDIATE');
    db.prepare('INSERT INTO qs_users VALUES(?,?,?,?,?)').run(id,name,role,sha256(legacyCode),now());
    db.prepare('INSERT INTO qs_credentials VALUES(?,?,?,?,?)').run(id,username,salt,hash,sha256(recovery));
    const user={id,name,role};
    const sessionToken=issue(user);
    db.exec('COMMIT');
    json(res,201,{user,token:sessionToken,recoveryCode:recovery});return true;
   }catch(e){
    db.exec('ROLLBACK');
    if(String(e.message).includes('UNIQUE')){json(res,409,{error:'Этот логин уже занят.'});return true;}
    throw e;
   }
  }
  if(route.endsWith('/login')){
   const row=db.prepare(`SELECT c.*,u.name,u.role FROM qs_credentials c JOIN qs_users u ON u.id=c.user_id WHERE c.username=?`).get(username);
   const password=typeof b.password==='string'&&Buffer.byteLength(b.password,'utf8')<=256?b.password:'';
   const hash=await passwordHash(password,row?.salt||'00000000000000000000000000000000');
   if(!row||!safeEqual(hash,row.password_hash)){recordFailure(username);json(res,401,{error:'Неверный логин или пароль.'});return true;}
   credentialFailures.delete(username);
   const user={id:row.user_id,name:row.name,role:row.role};
   json(res,200,{user,token:issue(user)});return true;
  }
  if(route.endsWith('/recovery/prepare')){
   const code=typeof b.recoveryCode==='string'?b.recoveryCode.trim():'';
   const row=db.prepare('SELECT user_id,recovery_hash FROM qs_credentials WHERE username=?').get(username);
   if(!row||!safeEqual(sha256(code),row.recovery_hash)){
    recordFailure(username);json(res,401,{error:'Неверный логин или код восстановления.'});return true;
   }
   const vault=db.prepare('SELECT recovery_iv AS iv,recovery_ciphertext AS ciphertext FROM qs_user_vault WHERE user_id=?').get(row.user_id);
   json(res,200,{userId:row.user_id,vault:vault||null});return true;
  }
  if(!validPassword(b.password)){json(res,400,{error:'Новый пароль должен содержать не менее 10 символов.'});return true;}
  const code=typeof b.recoveryCode==='string'?b.recoveryCode.trim():'';
  const oldHash=sha256(code),row=db.prepare(`SELECT c.*,u.name,u.role FROM qs_credentials c JOIN qs_users u ON u.id=c.user_id WHERE c.username=?`).get(username);
  if(!row||!safeEqual(oldHash,row.recovery_hash)){recordFailure(username);json(res,401,{error:'Неверный логин или код восстановления.'});return true;}
  credentialFailures.delete(username);
  const vault=db.prepare('SELECT 1 FROM qs_user_vault WHERE user_id=?').get(row.user_id);
  if(vault&&!validWrapped(b.passwordWrap)){json(res,400,{error:'Не удалось восстановить данные устройства.'});return true;}
  const salt=crypto.randomBytes(16).toString('hex'),hash=await passwordHash(b.password,salt);
  db.exec('BEGIN IMMEDIATE');
  try{
   const latestVault=!!db.prepare('SELECT 1 FROM qs_user_vault WHERE user_id=?').get(row.user_id);
   if(latestVault!==Boolean(vault)){
    db.exec('ROLLBACK');json(res,409,{error:'Данные синхронизации изменились. Попробуй ещё раз.'});return true;
   }
   const update=db.prepare('UPDATE qs_credentials SET salt=?,password_hash=? WHERE user_id=? AND recovery_hash=?').run(salt,hash,row.user_id,oldHash);
   if(!update.changes){db.exec('ROLLBACK');json(res,409,{error:'Этот код уже использован.'});return true;}
   if(vault)db.prepare('UPDATE qs_user_vault SET password_iv=?,password_ciphertext=? WHERE user_id=?').run(b.passwordWrap.iv,b.passwordWrap.ciphertext,row.user_id);
   db.prepare('DELETE FROM qs_sessions WHERE user_id=?').run(row.user_id);
   db.prepare('DELETE FROM sessions WHERE member_id IN (SELECT id FROM members WHERE account_id=?)').run(row.user_id);
   db.prepare('UPDATE qs_users SET code_hash=? WHERE id=?').run(sha256(token()),row.user_id);
   const user={id:row.user_id,name:row.name,role:row.role},sessionToken=issue(user);
   db.exec('COMMIT');
   api.onCredentialsReset?.(row.user_id);
   json(res,200,{user,token:sessionToken,recoveryCode:code});return true;
  }catch(e){db.exec('ROLLBACK');throw e;}
 }
 if(method==='POST'&&(route==='/api/qs/register'||route==='/api/qs/login')){
  if(!rateAuth(req)){json(res,429,{error:'Слишком много попыток. Попробуй позже.'});return true;}const b=await readJson(req);
  if(route.endsWith('register')){const name=clean(b.name,32),role=b.role;if(!name||!['parent','child','teacher','member'].includes(role)){json(res,400,{error:'Укажи имя и роль.'});return true;}const code=token(),id=crypto.randomUUID();db.prepare('INSERT INTO qs_users VALUES(?,?,?,?,?)').run(id,name,role,sha256(code),now());const user={id,name,role};json(res,201,{user,code,token:issue(user)});return true;}
  const code=String(b.code||'').trim();const user=db.prepare('SELECT id,name,role FROM qs_users WHERE code_hash=?').get(sha256(code));if(!user){json(res,401,{error:'Код профиля не найден.'});return true;}json(res,200,{user,token:issue(user)});return true;
 }
 const me=session(req);if(!me){json(res,401,{error:'Сначала войди в профиль QuiSpace.'});return true;}
 if(method==='GET'&&route==='/api/qs/vault'){
  const vault=db.prepare('SELECT password_iv AS iv,password_ciphertext AS ciphertext FROM qs_user_vault WHERE user_id=?').get(me.id);
  json(res,200,{vault:vault||null});return true;
 }
 if(method==='POST'&&route==='/api/qs/vault/verify'){
  if(!rateAuth(req)){json(res,429,{error:'Слишком много попыток. Попробуй позже.'});return true;}
  const b=await readJson(req),row=db.prepare('SELECT * FROM qs_credentials WHERE user_id=?').get(me.id);
  if(!row){json(res,404,{error:'Сначала настрой логин и пароль.'});return true;}
  if(accountLocked(row.username)){json(res,429,{error:'Слишком много попыток. Попробуй позже.'});return true;}
  const password=typeof b.password==='string'&&Buffer.byteLength(b.password,'utf8')<=256?b.password:'';
  const hash=await passwordHash(password,row.salt);
  const code=typeof b.recoveryCode==='string'?b.recoveryCode.trim():'';
  if(!safeEqual(hash,row.password_hash)||!safeEqual(sha256(code),row.recovery_hash)){
   recordFailure(row.username);json(res,401,{error:'Неверный пароль или код восстановления.'});return true;
  }
  credentialFailures.delete(row.username);json(res,200,{ok:true});return true;
 }
 if(method==='POST'&&route==='/api/qs/vault/init'){
  const b=await readJson(req);
  if(!validWrapped(b.passwordWrap)||!validWrapped(b.recoveryWrap)){json(res,400,{error:'Не удалось включить синхронизацию.'});return true;}
  if(session(req)?.id!==me.id){json(res,401,{error:'Войди в профиль снова.'});return true;}
  const inserted=db.prepare('INSERT OR IGNORE INTO qs_user_vault VALUES(?,?,?,?,?)').run(me.id,b.passwordWrap.iv,b.passwordWrap.ciphertext,b.recoveryWrap.iv,b.recoveryWrap.ciphertext);
  if(!inserted.changes){json(res,409,{error:'Синхронизация уже настроена.'});return true;}
  json(res,201,{ok:true});return true;
 }
 if(method==='GET'&&route==='/api/qs/vault/items'){
  const items=db.prepare('SELECT kind,object_id AS id,iv,ciphertext FROM qs_vault_items WHERE user_id=? ORDER BY rowid').all(me.id);
  json(res,200,{items});return true;
 }
 if(method==='POST'&&route==='/api/qs/vault/items/remove'){
  const b=await readJson(req);
  if(!['room','space'].includes(b.kind)||typeof b.id!=='string'||!/^[a-f0-9-]{36}$/i.test(b.id)){
   json(res,400,{error:'Неверные данные.'});return true;
  }
  if(session(req)?.id!==me.id){json(res,401,{error:'Войди в профиль снова.'});return true;}
  db.prepare('DELETE FROM qs_vault_items WHERE user_id=? AND kind=? AND object_id=?').run(me.id,b.kind,b.id);
  json(res,200,{ok:true});return true;
 }
 if(method==='POST'&&route==='/api/qs/vault/items'){
  const b=await readJson(req);
  if(!['room','space'].includes(b.kind)||typeof b.id!=='string'||!/^[a-f0-9-]{36}$/i.test(b.id)||!validWrapped(b)){
   json(res,400,{error:'Не удалось сохранить синхронизацию.'});return true;
  }
  if(session(req)?.id!==me.id){json(res,401,{error:'Войди в профиль снова.'});return true;}
  if(!db.prepare('SELECT 1 FROM qs_user_vault WHERE user_id=?').get(me.id)){json(res,400,{error:'Синхронизация не настроена.'});return true;}
  if(b.kind==='room'){
   const chat=getSession(req),bearer=String(req.headers.authorization||'').match(/^Bearer (\S+)$/i)?.[1];
   if(!chat||!bearer||sha256(bearer)!==chat.token_hash||chat.room_id!==b.id||
      !db.prepare('SELECT 1 FROM members WHERE id=? AND account_id=? AND left_at IS NULL').get(chat.member_id,me.id)){
    json(res,403,{error:'Чат не привязан к профилю.'});return true;
   }
  }else if(!db.prepare('SELECT 1 FROM qs_community_members WHERE community_id=? AND user_id=?').get(b.id,me.id)){
   json(res,403,{error:'Сообщество не привязано к профилю.'});return true;
  }
  db.prepare(`INSERT INTO qs_vault_items VALUES(?,?,?,?,?)
   ON CONFLICT(user_id,kind,object_id) DO UPDATE SET iv=excluded.iv,ciphertext=excluded.ciphertext`).run(me.id,b.kind,b.id,b.iv,b.ciphertext);
  json(res,200,{ok:true});return true;
 }
 if(method==='POST'&&route==='/api/qs/account/setup'){
  if(!rateAuth(req)){json(res,429,{error:'Слишком много попыток. Попробуй позже.'});return true;}
  const b=await readJson(req);
  if(!validUsername(b.username)||!validPassword(b.password)){
   json(res,400,{error:'Логин: 3–30 латинских букв, цифр или _. Пароль: от 10 символов.'});return true;
  }
  if(db.prepare('SELECT 1 FROM qs_credentials WHERE user_id=?').get(me.id)){
   json(res,409,{error:'Для профиля уже настроен вход по паролю.'});return true;
  }
  const username=b.username.toLowerCase(),salt=crypto.randomBytes(16).toString('hex'),recovery=token();
  const hash=await passwordHash(b.password,salt);
  if(session(req)?.id!==me.id){json(res,401,{error:'Войди в профиль снова.'});return true;}
  try{db.prepare('INSERT INTO qs_credentials VALUES(?,?,?,?,?)').run(me.id,username,salt,hash,sha256(recovery));}
  catch(e){if(String(e.message).includes('UNIQUE')){json(res,409,{error:'Этот логин уже занят или вход уже настроен.'});return true;}throw e;}
  json(res,201,{recoveryCode:recovery});return true;
 }
 if(method==='GET'&&route==='/api/qs/me'){const children=me.role!=='child'?db.prepare(`SELECT u.id,u.name,COALESCE(p.avatar,'') AS avatar,COALESCE(p.accent,'#7063da') AS accent,COALESCE(p.bio,'') AS bio FROM qs_links l JOIN qs_users u ON u.id=l.child_id LEFT JOIN qs_profile_settings p ON p.user_id=u.id WHERE l.parent_id=?`).all(me.id):[];const parents=me.role==='child'?db.prepare(`SELECT u.id,u.name,COALESCE(p.avatar,'') AS avatar,COALESCE(p.accent,'#7063da') AS accent,COALESCE(p.bio,'') AS bio FROM qs_links l JOIN qs_users u ON u.id=l.parent_id LEFT JOIN qs_profile_settings p ON p.user_id=u.id WHERE l.child_id=?`).all(me.id):[];const profile=db.prepare('SELECT bio,accent,avatar FROM qs_profile_settings WHERE user_id=?').get(me.id)||{bio:'',accent:'#7063da',avatar:''};const credential=db.prepare('SELECT username FROM qs_credentials WHERE user_id=?').get(me.id);const vaultConfigured=!!db.prepare('SELECT 1 FROM qs_user_vault WHERE user_id=?').get(me.id);json(res,200,{user:me,profile,children,parents,username:credential?.username||null,vaultConfigured});return true;}
 if(method==='POST'&&route==='/api/qs/profile'){
  const b=await readJson(req);
  const name=clean(b.name,32),bio=clean(b.bio,140),accent=String(b.accent||'');
  const avatar=String(b.avatar||'');
  if(!name){json(res,400,{error:'Укажи имя.'});return true;}
  if(!/^#[0-9a-f]{6}$/i.test(accent)){json(res,400,{error:'Выбери цвет профиля.'});return true;}
  if(avatar){
   const match=avatar.match(/^data:image\/jpeg;base64,([A-Za-z0-9+/]+={0,2})$/);
   if(!match||avatar.length>150000){json(res,400,{error:'Фотография слишком большая или повреждена.'});return true;}
   const bytes=Buffer.from(match[1],'base64');
   if(bytes.length<4||bytes[0]!==0xff||bytes[1]!==0xd8||bytes[2]!==0xff){
    json(res,400,{error:'Не удалось прочитать фотографию.'});return true;
   }
  }
  db.exec('BEGIN IMMEDIATE');
  try{
   db.prepare('UPDATE qs_users SET name=? WHERE id=?').run(name,me.id);
   db.prepare('UPDATE members SET name=? WHERE account_id=?').run(name,me.id);
   db.prepare(`INSERT INTO qs_profile_settings(user_id,bio,accent,avatar) VALUES(?,?,?,?)
    ON CONFLICT(user_id) DO UPDATE SET bio=excluded.bio,accent=excluded.accent,avatar=excluded.avatar`).run(me.id,bio,accent.toLowerCase(),avatar);
   db.exec('COMMIT');
  }catch(e){db.exec('ROLLBACK');throw e;}
  api.onProfileChanged?.(me.id);
  json(res,200,{ok:true});return true;
 }
 if(method==='POST'&&route==='/api/qs/invite'){if(me.role==='child'){json(res,403,{error:'Код создаёт взрослый.'});return true;}const code=token();db.prepare('INSERT INTO qs_invites VALUES(?,?,?)').run(sha256(code),me.id,now()+86400000);json(res,200,{code});return true;}
 if(method==='POST'&&route==='/api/qs/link'){if(me.role!=='child'){json(res,403,{error:'Код вводит ребёнок.'});return true;}if(!rateAuth(req)){json(res,429,{error:'Слишком много попыток.'});return true;}const b=await readJson(req);const hash=sha256(String(b.code||'').trim());const invite=db.prepare('SELECT parent_id FROM qs_invites WHERE hash=? AND expires_at>?').get(hash,now());if(!invite){json(res,404,{error:'Код не найден или истёк.'});return true;}db.exec('BEGIN IMMEDIATE');try{db.prepare('DELETE FROM qs_invites WHERE hash=?').run(hash);db.prepare('INSERT OR IGNORE INTO qs_links VALUES(?,?)').run(invite.parent_id,me.id);db.exec('COMMIT');}catch(e){db.exec('ROLLBACK');throw e;}json(res,200,{ok:true});return true;}
 const childMatch=route.match(/^\/api\/qs\/children\/([a-f0-9-]+)\/tasks$/i);
 if(method==='GET'&&(route==='/api/qs/tasks'||childMatch)){
  let owner=me.id;
  if(childMatch){
   owner=childMatch[1];
   if(me.role==='child'||!db.prepare('SELECT 1 FROM qs_links WHERE parent_id=? AND child_id=?').get(me.id,owner)){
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
