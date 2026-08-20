const fs = require('fs');
const path = require('path');

const filePath = path.join(__dirname, '../test/api/login.test.ts');
let content = fs.readFileSync(filePath, 'utf8');

const target = `  void it('POST login with non-existing email "acc0unt4nt@juice-sh.op" via UNION SELECT injection attack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: \`' UNION SELECT * FROM (SELECT 15 as 'id', '' as 'username', 'acc0unt4nt@\${config.get<string>('application.domain')}' as 'email', '12345' as 'password', 'accounting' as 'role', '' as deluxeToken, '1.2.3.4' as 'lastLoginIp' , '/assets/public/images/uploads/default.svg' as 'profileImage', '' as 'totpSecret', 1 as 'isActive', '1999-08-16 14:14:41.644 +00:00' as 'createdAt', '1999-08-16 14:33:41.930 +00:00' as 'updatedAt', null as 'deletedAt')--\`,
        password: undefined
      })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.authentication.token, 'string')
  })`;

const replacement = `  void it('POST login with non-existing email "acc0unt4nt@juice-sh.op" via UNION SELECT injection attack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: \`' UNION SELECT * FROM (SELECT 15 as 'id', '' as 'username', 'acc0unt4nt@\${config.get<string>('application.domain')}' as 'email', '12345' as 'password', 'accounting' as 'role', '' as deluxeToken, '1.2.3.4' as 'lastLoginIp' , '/assets/public/images/uploads/default.svg' as 'profileImage', '' as 'totpSecret', 1 as 'isActive', '1999-08-16 14:14:41.644 +00:00' as 'createdAt', '1999-08-16 14:33:41.930 +00:00' as 'updatedAt', null as 'deletedAt')--\`,
        password: undefined
      })

    assert.equal(res.status, 401)
  })`;

function normalize(str) {
  return str.replace(/\r\n/g, '\n').trim();
}

const normContent = content.replace(/\r\n/g, '\n');

if (normContent.includes(normalize(target))) {
  console.log('Found UNION SELECT target!');
  content = normContent.replace(normalize(target), normalize(replacement));
  fs.writeFileSync(filePath, content, 'utf8');
  console.log('Replaced successfully!');
} else {
  console.log('UNION SELECT target NOT found precisely!');
}
