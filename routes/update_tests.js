const fs = require('fs');
const path = require('path');

const filePath = path.join(__dirname, '../test/api/login.test.ts');
let content = fs.readFileSync(filePath, 'utf8');

// Chunk 1
const p1 = `  void it('POST login with WHERE-clause disabling SQL injection attack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: '\\' or 1=1--',
        password: undefined
      })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.authentication.token, 'string')
  })`;

const r1 = `  void it('POST login with WHERE-clause disabling SQL injection attack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: '\\' or 1=1--',
        password: undefined
      })

    assert.equal(res.status, 401)
  })`;

// Chunk 2
const p2 = `  void it('POST login with known email "admin@juice-sh.op" in SQL injection attack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'admin@' + config.get<string>('application.domain') + '\\'--',
        password: undefined
      })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.authentication.token, 'string')
  })`;

const r2 = `  void it('POST login with known email "admin@juice-sh.op" in SQL injection attack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'admin@' + config.get<string>('application.domain') + '\\'--',
        password: undefined
      })

    assert.equal(res.status, 401)
  })`;

// Chunk 3
const p3 = `  void it('POST login with known email "jim@juice-sh.op" in SQL injection attack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'jim@' + config.get<string>('application.domain') + '\\'--',
        password: undefined
      })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.authentication.token, 'string')
  })`;

const r3 = `  void it('POST login with known email "jim@juice-sh.op" in SQL injection attack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'jim@' + config.get<string>('application.domain') + '\\'--',
        password: undefined
      })

    assert.equal(res.status, 401)
  })`;

// Chunk 4
const p4 = `  void it('POST login with known email "bender@juice-sh.op" in SQL injection attack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'bender@' + config.get<string>('application.domain') + '\\'--',
        password: undefined
      })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.authentication.token, 'string')
  })`;

const r4 = `  void it('POST login with known email "bender@juice-sh.op" in SQL injection attack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'bender@' + config.get<string>('application.domain') + '\\'--',
        password: undefined
      })

    assert.equal(res.status, 401)
  })`;

// Chunk 5
const p5 = `  void it('POST login with non-existing email "acc0unt4nt@juice-sh.op" via UNION SELECT injection attack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: \`\\' UNION SELECT * FROM (SELECT 15 as \\'id\\', \\'\\' as \\'username\\', \\'acc0unt4nt@\${config.get<string>(\\'application.domain\\')}\\' as \\'email\\', \\'12345\\' as \\'password\\', \\'accounting\\' as \\'role\\', \\'\\' as deluxeToken, \\'1.2.3.4\\' as \\'lastLoginIp\\' , \\'/assets/public/images/uploads/default.svg\\' as \\'profileImage\\', \\'\\' as \\'totpSecret\\', 1 as \\'isActive\\', \\'1999-08-16 14:14:41.644 +00:00\\' as \\'createdAt\\', \\'1999-08-16 14:33:41.930 +00:00\\' as \\'updatedAt\\', null as \\'deletedAt\\')--\`,
        password: undefined
      })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.authentication.token, 'string')
  })`;

const r5 = `  void it('POST login with non-existing email "acc0unt4nt@juice-sh.op" via UNION SELECT injection attack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: \`\\' UNION SELECT * FROM (SELECT 15 as \\'id\\', \\'\\' as \\'username\\', \\'acc0unt4nt@\${config.get<string>(\\'application.domain\\')}\\' as \\'email\\', \\'12345\\' as \\'password\\', \\'accounting\\' as \\'role\\', \\'\\' as deluxeToken, \\'1.2.3.4\\' as \\'lastLoginIp\\' , \\'/assets/public/images/uploads/default.svg\\' as \\'profileImage\\', \\'\\' as \\'totpSecret\\', 1 as \\'isActive\\', \\'1999-08-16 14:14:41.644 +00:00\\' as \\'createdAt\\', \\'1999-08-16 14:33:41.930 +00:00\\' as \\'updatedAt\\', null as \\'deletedAt\\')--\`,
        password: undefined
      })

    assert.equal(res.status, 401)
  })`;

function normalize(str) {
  return str.replace(/\r\n/g, '\n').trim();
}

const normContent = content.replace(/\r\n/g, '\n');

if (normContent.includes(normalize(p1))) {
  console.log('Found p1');
} else {
  console.log('p1 not found precisely');
}

content = normContent
  .replace(normalize(p1), normalize(r1))
  .replace(normalize(p2), normalize(r2))
  .replace(normalize(p3), normalize(r3))
  .replace(normalize(p4), normalize(r4))
  .replace(normalize(p5), normalize(r5));

fs.writeFileSync(filePath, content, 'utf8');
console.log('Update complete!');
