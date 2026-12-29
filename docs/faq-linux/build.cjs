// Run with Node.js 20+ from any directory.
const fs = require('node:fs');
const assert = require('node:assert/strict');
process.chdir(__dirname);
const read = file => fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '');
const lines = file => read(file).trimEnd().split(/\r?\n/);
const json = file => JSON.parse(read(file));
const write = (file, value) => fs.writeFileSync(file, JSON.stringify(value, null, 2) + '\n');
const path = '../../lib/l10n/';
const labels = json('labels.json');
const app = read(path + 'app_localizations.dart');
function languageMap(property) {
  const block = app.split('String get ' + property + ' => switch (this) {')[1].split('};')[0];
  return Object.fromEntries([...block.matchAll(/AppLanguage\.(\w+) => '([^']+)'/g)].map(m => [m[1], m[2]]));
}
const names = languageMap('nativeName');
const languages = Object.entries(languageMap('storageValue')).filter(([id]) => id !== 'system')
  .map(([id, code]) => ({code, name:names[id], dir:['ar','fa','he','ps','ur'].includes(code)?'rtl':'ltr'}));
assert.equal(languages.length,70);
const compiled = JSON.parse(read(path + 'generated_catalogs.dart')
  .split('const translationCatalogs = <String, Map<String, String>>')[1].trim().slice(0,-1)
  .replace(/,\s*}/g,'}').replaceAll('\\$','$'));
const adapt = (s, lang) => s.replaceAll('Windows','Linux').replaceAll('Stealth',lang==='fr'?'Furtif':'Stealth');
const fr = json(path+'catalogs/fr.json');
const keyByText = new Map(Object.entries(fr).map(([k,v])=>[adapt(v,'fr').replace(/\{(seconds|city)\}/g,'…').replace(/\s+/g,' '),k]));
const source = lines('solutions/fr.txt');
const sections = ['Accès Internet','Compte','Appareils','Connexion VPN','Linux','Emplacements','Protocole VPN','OpenVPN','Réglages','Diagnostic'];
const protocols = ['WireGuard','AmneziaWG','OpenVPN'];
const rows = [];
const chapters = [];
for (const line of lines('../erreurs-linux.fr.md')) {
  if(line.startsWith('## ')) chapters.push({name:line.slice(3),entries:[]});
  if(!line.startsWith('| ') || line.startsWith('| Message d') || line.startsWith('| ---')) continue;
  const [,text,solution] = line.split('|').map(s=>s.trim());
  const key = keyByText.get(text);
  assert.ok(key,'Not a text of the application: '+text);
  assert.ok(!rows.some(r=>r.key===key),'Listed twice: '+text);
  const expected = solution.replace(/« (.+?) »|\x60[^\x60]+\x60/g,(m,label)=>{
    if(protocols.includes(label)) return m;
    const value = label==='Furtif'?'Stealth':label||m;
    const id = Object.keys(labels).find(id=>labels[id]===value);
    assert.ok(id,'Missing in labels.json: '+value);
    return id;
  }).replace('mode Furtif','mode @41');
  const index = source.indexOf(expected);
  assert.ok(index>=0,'Missing in solutions/fr.txt: '+expected);
  rows.push({id:rows.length+1,topic:chapters.length-1,key,index});
  chapters.at(-1).entries.push({text,solution});
}
assert.equal(chapters.length,sections.length);
assert.equal(new Set(source).size,source.length,'Repeated line in solutions/fr.txt');
assert.deepEqual(source.flatMap((s,i)=>rows.some(r=>r.index===i)?[]:[i+1]),[],'Unused lines, to remove from every file of solutions');
assert.deepEqual(Object.keys(labels).filter(id=>!source.some(s=>s.match(/@\d+/g)?.includes(id))),[],'Unused in labels.json');
// Texts of the Linux window: the updates exist only on Windows.
const dart = fs.readdirSync('../../lib',{recursive:true})
  .filter(file=>file.endsWith('.dart') && !/(^|[\\/])(windows_|generated_catalogs)/.test(file))
  .map(file=>read('../../lib/'+file)).join('\n').replace(/'\s*\n\s*'/g,'');
const shown = key => dart.includes("'"+key+"'") || dart.includes('"'+key+'"');
assert.deepEqual([...rows.map(r=>r.key),...Object.values(labels).filter(s=>!s.startsWith('\x60'))].filter(key=>!shown(key)),[],'Not shown by the Linux window');
const page = read('page.html.in');
const {itemOf,searchOf,matches,languageOf} = new Function(page.match(/<script>([\s\S]*?)<\/script>/)[1]+'return {itemOf,searchOf,matches,languageOf}')();
for(const [tag,code] of Object.entries({
  fr:'fr','de-CH':'de','pt-PT':'pt_BR',no:'nb','nb-NO':'nb',tl:'fil',iw:'he',
  zh:'zh_Hans','zh-CN':'zh_Hans','zh-Hans-HK':'zh_Hans','zh-TW':'zh_Hant','zh-MO':'zh_Hant','zh-Hant-MO':'zh_Hant'
})) assert.equal(languageOf(tag),code,tag);
const tokens = s => (s.match(/@\d+|FuzeVPN|WireGuard|OpenVPN|Linux|fuzevpn|openvpn/g)||[]).sort();
const data = {};
const pending = new Map();
for(const lang of languages){
  const {code} = lang;
  const file = 'solutions/'+code+'.txt';
  const catalog = json(path+'catalogs/'+code+'.json');
  const get = key => {
    assert.ok(catalog[key]?.trim(),code+' '+key);
    assert.equal(catalog[key],compiled[code][key]);
    return adapt(catalog[key],code);
  };
  const topics = sections.map(key=>key==='OpenVPN'||key==='Linux'?key:get(key));
  const messages = rows.map(r=>get(r.key));
  for(const message of messages) {
    const search = searchOf(message.replaceAll('{seconds}','12').replaceAll('{city}','Paris'));
    assert.ok(search.words.length && matches(search,itemOf(message)),code+' search: '+message);
  }
  const translated = lines(file);
  assert.equal(translated.length,source.length,code);
  const answers = translated.map((s,i)=>{
    assert.ok(s.trim() && !s.includes('\uFFFD'),code+' '+(i+1));
    const context = code+' '+(i+1);
    assert.deepEqual(tokens(s).filter(t=>t.startsWith('@')),tokens(source[i]).filter(t=>t.startsWith('@')),context);
    for(const term of tokens(source[i])) assert.ok(tokens(s).includes(term),context+' '+term);
    const answer = s.replace(/@\d+/g, id=>{
      const key = labels[id];
      if(key.startsWith('\x60')) return key;
      const label = id==='@41'?adapt('Stealth',code):get(key);
      if(code==='fr') return source[i].includes('mode @41')&&id==='@41'?label:'« '+label+' »';
      if(['ja','zh_Hant'].includes(code)) return '「'+label+'」';
      if(['de','cs','sk','pl','bg','ro','hu','lt','sl'].includes(code)) return '„'+label+'“';
      return '“'+label+'”';
    });
    assert.ok(!answer.includes('@'),code);
    return answer;
  });
  const entries = rows.map(({id,topic,key,index},i)=>({
    id,topic,original:catalog[key],message:messages[i],solution:answers[index]
  }));
  const french = code==='fr'?[]:translated.flatMap((s,i)=>s===source[i]?[i+1]:[]);
  if(french.length) pending.set(french.join(' '),[...pending.get(french.join(' '))||[],code]);
  data[code]={...lang,title:get('Aide'),all:get('Tous'),language:get('Langue'),topics,entries};
}
const html = s => s.replaceAll('&','&amp;').replaceAll('<','&lt;');
const chaptersHtml = chapters.map(({name,entries})=>'<section><h2>'+html(name)+'</h2>\n'+entries.map(({text,solution})=>
  '<details><summary>'+html(text)+'</summary><p><b>Solution</b><br>'+html(solution).replace(/\x60([^\x60]+)\x60/g,'<code>$1</code>')+'</p></details>\n'
).join('')+'</section>').join('\n');
fs.writeFileSync('../erreurs-linux.fr.html',read('../erreurs-linux.fr.html').replace(/(<\/form>\n)[\s\S]*(<\/main>)/,(_,start,end)=>start+chaptersHtml+end));
if(pending.size) {
  for(const [list,codes] of pending) console.log('Still in French, lines',list,'of solutions:',codes.join(' '));
  process.exit(1);
}
fs.mkdirSync('site/data',{recursive:true});
write('site/data/languages.json',languages);
for(const [code,value] of Object.entries(data))write('site/data/'+code+'.json',value);
const embedded = JSON.stringify(data,(key,value)=>key==='original'?undefined:value).replaceAll('<','\\u003c');
fs.writeFileSync('site/index.html',page.replace('/*DATA*/',()=>embedded));
console.log(languages.length,'languages,',rows.length,'entries,',source.length,'solutions');
