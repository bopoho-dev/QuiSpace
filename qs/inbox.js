'use strict';

function normalizeDue(value) {
 if(typeof value!=='string'||!/^\d{4}-\d{2}-\d{2}(T(?:[01]\d|2[0-3]):[0-5]\d)?$/.test(value))return null;
 const day=value.slice(0,10);
 const date=new Date(day+'T00:00:00Z');
 return Number.isFinite(+date)&&date.toISOString().slice(0,10)===day?value:null;
}

function listedHomework(text,date) {
 const lines=text.split(/\r?\n/).map(line=>line.trim()).filter(Boolean);
 const first=lines.findIndex(line=>/^1[.)]\s+/.test(line));
 if(first<1||!/(?:нужно|надо|потрібно|треба)\s+(?:сделать|зробити)\s+(?:уроки|домашн[а-яіїє]*\s+(?:задание|завдання)|завдання)\s*[:.!]?$/iu.test(lines[first-1]))return null;
 const heading=lines[first-1];
 const due=/(?:сегодня|сьогодні)/iu.test(heading)?date:null;
 const tasks=[];
 for(let i=first;i<lines.length;i++){
  const item=lines[i].match(/^(\d+)[.)]\s+(.+)/);
  if(!item){
   if(/^(?:когда закончишь|коли закінчиш)[, —]/iu.test(lines[i])&&i===lines.length-1)break;
   return null;
  }
  if(Number(item[1])!==tasks.length+1||!/^(?:по\s+.+?\s+[—–-]\s+|з\s+.+?\s+[—–-]\s+)/iu.test(item[2]))return null;
  const title=item[2].replace(/[.!]+$/,'');
  if(!/(?:прочит|напис|подготов|підготу|выполни|викона|выуч|вивч|реши|розв['’ʼ]яж|сдела|зроб)/iu.test(title)||/(?:завтра|послезавтра|до\s+\d|\d{1,2}:\d{2})/iu.test(title))return null;
  tasks.push({title,due});
 }
 return tasks.length>1?tasks:null;
}

function shouldAnalyze(text) {
 const content=text.replace(/https?:\/\/\S+/gi,'').trim();
 if(!content)return false;
 if(/^(?:посмотри|глянь|открой|смотри|подивись|відкрий)(?:\s+(?:это|це|ссылку|посилання))?[\s.!:]*$/iu.test(content))return false;
 return true;
}

module.exports={listedHomework,normalizeDue,shouldAnalyze};
