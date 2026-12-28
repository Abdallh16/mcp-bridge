'use strict';
const crypto=require('node:crypto'); const fs=require('node:fs'); const path=require('node:path');
const root=path.resolve(__dirname,'..');
const configPath=path.join(root,'mcp-bridge.config.json'); const envPath=path.join(root,'.env.local');
for(const file of [configPath,envPath]) if(fs.existsSync(file)){console.error(`Refusing to overwrite ${path.basename(file)}`);process.exit(1);}
const token=crypto.randomBytes(32).toString('hex');
const config={policy:{writePolicy:'confirm',allowDynamicServers:false},users:[{id:'owner',token,policy:{writePolicy:'confirm'}}],servers:[]};
fs.writeFileSync(configPath,JSON.stringify(config,null,2)+'\n',{mode:0o600,flag:'wx'});
fs.writeFileSync(envPath,'NODE_ENV=production\nHOST=127.0.0.1\nPORT=10000\nMCP_BRIDGE_CONFIG=./mcp-bridge.config.json\nMCP_BRIDGE_AUDIT_STDOUT=true\n',{mode:0o600,flag:'wx'});
console.log('Created mcp-bridge.config.json and .env.local (both mode 0600).');
console.log('Add your MCP servers to mcp-bridge.config.json, then run: npm start');
console.log('Your owner Bearer token is stored only in mcp-bridge.config.json; do not commit it.');
