require('dotenv').config();
const { readFile } = require('node:fs/promises');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const { Permission, Role, User } = require('./models');
const descriptions = { 'users:read':'Xem danh sách và chi tiết người dùng', 'users:create':'Tạo người dùng', 'users:update':'Sửa, khóa hoặc mở khóa người dùng', 'users:delete':'Xóa người dùng', 'roles:read':'Xem vai trò và quyền', 'roles:create':'Tạo vai trò', 'roles:update':'Sửa vai trò và quyền', 'roles:delete':'Xóa vai trò', 'roles:assign':'Gán hoặc gỡ vai trò', 'permissions:read':'Xem danh mục quyền' };
const roles = [
  { code:'super-admin', name:'Quản trị viên tối cao', permissions:Object.keys(descriptions) },
  { code:'user-manager', name:'Quản lý người dùng', permissions:['users:read','users:create','users:update','roles:read','roles:assign','permissions:read'] },
  { code:'auditor', name:'Kiểm toán viên', permissions:['users:read','roles:read','permissions:read'] },
  { code:'member', name:'Thành viên', permissions:[] }
];
const customRole = {
  code: 'tro-giang',
  name: 'Trợ giảng',
  description: 'Vai trò tùy chỉnh dùng để minh họa quyền xem danh sách người dùng.',
  permissions: ['users:read'],
  isSystem: false,
};

const demoUsers = [
  { email: 'tuyen.pn235455@sis.hust.edu.vn', fullName: 'Phạm Ngọc Tuyên', roleCodes: ['super-admin'] },
  { email: 'manager@sis.hust.edu.vn', fullName: 'Quản lý minh họa', roleCodes: ['user-manager'] },
  { email: 'auditor@sis.hust.edu.vn', fullName: 'Kiểm toán viên minh họa', roleCodes: ['auditor'] },
  { email: 'member@sis.hust.edu.vn', fullName: 'Thành viên minh họa', roleCodes: ['member'] },
  { email: 'nguyen.trogiang@example.test', fullName: 'Nguyễn Trợ Giảng', roleCodes: ['tro-giang'] },
].map(user => ({ ...user, password: 'Admin@2026' }));

async function readUsers() {
  const source = process.env.SEED_USERS_FILE;
  if (!source && process.env.NODE_ENV === 'production') {
    throw new Error('Cần SEED_USERS_FILE để seed dữ liệu production.');
  }
  const users = source ? JSON.parse(await readFile(source, 'utf8')) : demoUsers;
  const allowedRoles = new Set([...roles.map(role => role.code), customRole.code]);
  const isValid = user => user
    && typeof user.email === 'string' && /^\S+@\S+\.\S+$/.test(user.email.trim())
    && typeof user.fullName === 'string' && user.fullName.trim().length >= 2 && user.fullName.trim().length <= 100
    && typeof user.password === 'string' && /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/.test(user.password)
    && (!source || user.password !== 'Admin@2026')
    && Array.isArray(user.roleCodes) && user.roleCodes.length > 0
    && user.roleCodes.every(code => allowedRoles.has(code));
  if (!Array.isArray(users) || !users.every(isValid)) throw new Error('Danh sách seed chứa dữ liệu không hợp lệ.');
  if (!users.some(user => user.roleCodes.includes('super-admin'))) throw new Error('Cần ít nhất một tài khoản super-admin trong seed.');
  const emails = users.map(user => user.email.trim().toLowerCase());
  if (emails.length !== new Set(emails).size) throw new Error('Trùng email trong danh sách seed.');
  return users;
}

async function main() {
  if (!process.env.MONGODB_URI) throw new Error('Thiếu MONGODB_URI');
  const users = await readUsers();
  await mongoose.connect(process.env.MONGODB_URI);
  try {
    await Promise.all([User.init(), Role.init(), Permission.init()]);
    for (const [code, description] of Object.entries(descriptions)) {
      const [resource, action] = code.split(':');
      await Permission.updateOne({ code }, { $set: { resource, action, description } }, { upsert: true });
    }
    for (const role of roles) {
      await Role.updateOne({ code: role.code }, { $set: { ...role, isSystem: true } }, { upsert: true });
    }
    await Role.updateOne({ code: customRole.code }, { $setOnInsert: customRole }, { upsert: true });
    const roleIds = new Map((await Role.find()).map(role => [role.code, role._id]));
    // Thứ tự mặc định của danh sách là mới nhất trước. Tạo tài khoản đầu vào đầu tiên sau cùng.
    for (const { email, fullName, password, roleCodes } of [...users].reverse()) {
      const normalizedEmail = email.trim().toLowerCase();
      if (await User.exists({ email: normalizedEmail })) continue;
      await User.updateOne(
        { email: normalizedEmail },
        { $setOnInsert: {
          email: normalizedEmail,
          fullName: fullName.trim(),
          passwordHash: await bcrypt.hash(password, 10),
          roles: [...new Set(roleCodes)].map(code => roleIds.get(code)),
        } },
        { upsert: true },
      );
    }
    console.log('Seed hoàn tất.');
  } finally {
    await mongoose.disconnect();
  }
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
