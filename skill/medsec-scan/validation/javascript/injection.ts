// medsec 규칙 시험 코드 — 각 표시 주석 바로 다음 줄에서 해당 규칙이 탐지(ruleid 표시)되거나 탐지되지 않아야(ok 표시) 한다.
// 일부러 취약하게 작성한 코드이며 실행용이 아니다.
import { Controller, Get, Post, Param, Query, Body, Res } from '@nestjs/common';
import { exec, execFile } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import axios from 'axios';
import * as vm from 'vm';

@Controller('demo')
export class DemoController {
  constructor(private readonly http: any, private readonly db: any) {}

  @Get('file/:name')
  read(@Param('name') name: string) {
    const p = '/srv/uploads/' + name;
    // ruleid: medsec.js.path-traversal
    return fs.readFileSync(p);
  }

  @Get('file-safe/:name')
  readSafe(@Param('name') name: string) {
    const p = '/srv/uploads/' + path.basename(name);
    // ok: medsec.js.path-traversal
    return fs.readFileSync(p);
  }

  @Get('proxy')
  proxy(@Query('url') url: string) {
    // ruleid: medsec.js.ssrf
    return axios.get(url);
  }

  @Get('proxy2')
  proxy2(@Query('url') url: string) {
    // ruleid: medsec.js.ssrf
    this.http.get(url);
    // ok: medsec.js.ssrf
    return this.db.lookup(url);
  }

  @Get('go')
  go(@Query('next') next: string, @Res() res: any) {
    // ruleid: medsec.js.open-redirect
    return res.redirect(next);
  }

  @Get('hello')
  hello(@Query('name') name: string, @Res() res: any) {
    // ruleid: medsec.js.reflected-xss
    res.send('<h1>Hello ' + name + '</h1>');
  }

  @Get('report')
  report(@Query('file') file: string, @Res() res: any) {
    // ruleid: medsec.js.path-traversal
    const data = fs.readFileSync(file);
    // ok: medsec.js.reflected-xss
    res.send(data);
    // ok: medsec.js.reflected-xss
    res.send('<p>' + escapeHtml(file) + '</p>');
    // ruleid: medsec.js.reflected-xss
    res.send(this.view.wrap(file));
  }

  @Post('grant')
  grant(@Body() dto: any) {
    // ruleid: medsec.js.security-decision-from-input
    if (dto.isAdmin) { return this.db.grantAll(); }
    // ok: medsec.js.security-decision-from-input
    if (dto.name) { return 1; }
  }

  async findPatient(id: string) {
    // ruleid: medsec.js.sql-injection
    return this.db.query(`SELECT * FROM patient WHERE id = ${id}`);
  }

  async findPatientSafe(id: string) {
    // ok: medsec.js.sql-injection
    return this.db.query('SELECT * FROM patient WHERE id = $1', [id]);
  }
}

export function run(cmd: string, userCode: string) {
  // ruleid: medsec.js.os-command-injection
  exec('convert ' + cmd);
  // ok: medsec.js.os-command-injection
  exec('ls -al');
  // ok: medsec.js.os-command-injection
  execFile('convert', [cmd]);
  // ruleid: medsec.js.spawn-shell
  require('child_process').spawn('sh', ['-c', cmd], { shell: true });
  // ruleid: medsec.js.code-injection
  eval(userCode);
  // ruleid: medsec.js.code-injection
  const f = new Function('a', userCode);
  // ruleid: medsec.js.code-injection
  vm.runInNewContext(userCode);
  // ok: medsec.js.code-injection
  eval("1 + 1");
}

export function dom(el: HTMLElement, html: string) {
  // ruleid: medsec.js.dom-xss
  el.innerHTML = html;
  // ok: medsec.js.dom-xss
  el.innerHTML = DOMPurify.sanitize(html);
  // ok: medsec.js.dom-xss
  el.innerHTML = "<b>static</b>";
  const next = new URLSearchParams(location.search).get('next');
  // ruleid: medsec.js.open-redirect
  window.location.href = next;
}

export function xml(libxmljs: any, body: string, xpath: any, doc: any, user: string, ldap: any) {
  // ruleid: medsec.js.xxe
  libxmljs.parseXml(body, { noent: true });
  // ok: medsec.js.xxe
  libxmljs.parseXml(body, { noent: false });
  // ruleid: medsec.js.xpath-injection
  xpath.select(`//user[name='${user}']`, doc);
  // ruleid: medsec.js.ldap-injection
  ldap.search('dc=example', { filter: `(uid=${user})` }, () => {});
  // ruleid: medsec.js.redos
  const re = new RegExp(user);
  // ok: medsec.js.redos
  const re2 = new RegExp("^[a-z]+$");
}
