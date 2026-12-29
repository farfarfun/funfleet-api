// The only host contact is a one-request Responses API relay. Never execute model output.
const http = require('node:http');
const fs = require('node:fs');
const {spawn} = require('node:child_process');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const relay = http.createServer((req, res) => {
  if (req.method !== 'POST' || req.url !== '/v1/responses') return res.writeHead(404).end();
  const upstream = http.request({socketPath:'/model.sock', method:'POST', path:req.url,
    headers:{'content-type':'application/json'}}, response=>{
    res.writeHead(response.statusCode, {'content-type':'text/event-stream'});
    response.pipe(res);
  });
  upstream.on('error', ()=>res.writeHead(502).end());
  req.pipe(upstream);
});
relay.listen(0,'127.0.0.1',()=>{
  fs.writeFileSync('config.toml',`model_provider = "bounded"
[model_providers.bounded]
name = "bounded"
base_url = "http://127.0.0.1:${relay.address().port}/v1"
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0
`);
  fs.writeFileSync('schema.json', JSON.stringify({type:'object',additionalProperties:false,
    required:['content'],properties:{content:{type:'string'}}}));
  const cli=spawn('/usr/local/bin/codex',['exec','--sandbox','read-only','--ephemeral',
    '--skip-git-repo-check','--output-schema','schema.json','--output-last-message','answer',
    '--model',input.model,'-'], {env:{PATH:process.env.PATH,HOME:'/tmp',CODEX_HOME:'/tmp'},
    stdio:['pipe','ignore','inherit']});
  const action = input.review
    ? 'Review this single file. Return a concise analysis as JSON with one string field content. Do not modify it.'
    : 'Return the complete revised contents of this single file as JSON with one string field content.';
  cli.stdin.end(action+' Do not use tools.\n'+JSON.stringify(input));
  cli.on('close',code=>{
    relay.close();
    if(code!==0)process.exit(1);
    const result=JSON.parse(fs.readFileSync('answer','utf8'));
    if(typeof result.content!=='string' || Object.keys(result).length!==1)process.exit(1);
    process.stdout.write(JSON.stringify(result));
  });
});
