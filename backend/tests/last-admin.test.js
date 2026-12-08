const { test } = require('node:test');
const assert = require('node:assert/strict');
const { once } = require('node:events');
const { randomUUID } = require('node:crypto');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');
const app = require('../server');
const { User, Role } = require('../models');

// Use a disposable database on a test replica set. No credentials from .env
// are used for connecting. The random database is dropped after the test.
test('concurrent lock, deletion and role removal preserve an active admin', async t => {
  const uri = process.env.RBAC_TEST_URI;
  assert.ok(uri, 'Set RBAC_TEST_URI to a local test replica set URI');
  assert.equal(new URL(uri).hostname, '127.0.0.1');
  const dbName = 'rbac_test_' + randomUUID().replaceAll('-', '');
  await mongoose.connect(uri, { dbName });
  t.after(async () => {
    if (mongoose.connection.name === dbName) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
  });
  process.env.JWT_SECRET = randomUUID();
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const permissions = ['users:update', 'users:delete', 'roles:assign'];
  const admin = await Role.create({ code: 'super-admin', name: 'Admin', permissions });
  const operator = await Role.create({ code: 'operator', name: 'Operator', permissions });
  const create = (name, role) => User.create({
    email: name + '@example.test', fullName: name, passwordHash: 'unused', roles: [role._id],
  });
  const actor = await create('operator', operator);
  const headers = { Authorization: 'Bearer ' + jwt.sign({ sub: String(actor._id) }, process.env.JWT_SECRET), 'Content-Type': 'application/json' };
  const base = 'http://127.0.0.1:' + server.address().port + '/api/v1/users/';
  const operations = [
    id => fetch(base + id, { method: 'PATCH', headers, body: JSON.stringify({ status: 'locked' }) }),
    id => fetch(base + id, { method: 'DELETE', headers }),
    id => fetch(base + id + '/roles/' + admin.id, { method: 'DELETE', headers }),
  ];
  for (let i = 0; i < operations.length; i++) {
    const users = await Promise.all([create('left' + i, admin), create('right' + i, admin)]);
    const results = await Promise.all([operations[i](users[0].id), operations[(i+1)%3](users[1].id)]);
    assert.equal(results.filter(r => r.ok).length, 1);
    const refused = results.find(r => r.status === 409);
    assert.ok(refused);
    assert.equal((await refused.json()).error.code, 'LAST_SUPER_ADMIN');
    assert.equal(await User.countDocuments({ status: 'active', roles: admin._id }), 1);
    await User.deleteMany({ _id: { $in: users.map(u => u._id) } });
  }
});
