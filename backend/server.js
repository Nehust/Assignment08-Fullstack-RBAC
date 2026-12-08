require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { User, Role, Permission } = require('./models');
const app = express();
const api = express.Router();
const origins = (process.env.CORS_ORIGINS || '').split(',').map(x => x.trim()).filter(Boolean);
app.use(cors({origin: (origin, cb) => cb(null, !origin || origins.includes(origin)), methods:['GET','POST','PATCH','PUT','DELETE','OPTIONS'], allowedHeaders:['Authorization','Content-Type'], exposedHeaders:['Location']}));
app.use(express.json());
app.get('/health', (_req, res) => {
  res.set('Cache-Control', 'no-store').status(200).json({ status: 'ok' });
});
const wrap = handler => async (req, res, next) => {
  try {
    await handler(req, res, next);
  } catch (error) {
    next(error);
  }
};
class HttpError extends Error { constructor(status, code, message, details) { super(message); this.status=status; this.code=code; this.details=details; } }
const fail = (status,code,message,details) => { throw new HttpError(status,code,message,details); };
const issue = (field, issue, message) => ({field,issue,message});
const invalid = details => fail(400,'VALIDATION_ERROR','Dữ liệu đầu vào không hợp lệ.',details);
const idOK = id => mongoose.isObjectIdOrHexString(id);
const str = v => typeof v === 'string';
const keys = (body,allowed,errors) => { if (!body || typeof body !== 'object' || Array.isArray(body)) { errors.push(issue('body','INVALID_VALUE','Body phải là object.')); return; } for (const k of Object.keys(body)) if (!allowed.includes(k)) errors.push(issue(k,'FIELD_NOT_ALLOWED','Trường không được phép.')); };
const userView = u => ({id:String(u._id),email:u.email,fullName:u.fullName,phone:u.phone ?? null,status:u.status,roles:(u.roles || []).filter(Boolean).map(r=>({id:String(r._id),code:r.code,name:r.name})),lastLoginAt:u.lastLoginAt,createdAt:u.createdAt,updatedAt:u.updatedAt});
const roleView = async r => ({id:String(r._id),code:r.code,name:r.name,description:r.description,isSystem:r.isSystem,permissions:r.permissions,userCount:await User.countDocuments({roles:r._id,status:{$ne:'deleted'}}),createdAt:r.createdAt,updatedAt:r.updatedAt});
const permissionView = p => ({code:p.code,resource:p.resource,action:p.action,description:p.description});
const perms = user => [...new Set(user.roles.filter(Boolean).flatMap(r=>r.permissions))].sort();
const requirePermission = p => [authenticate, (req,res,next) => { if (!req.permissions.includes(p)) return next(new HttpError(403,'FORBIDDEN','Bạn không có quyền thực hiện thao tác này.')); next(); }];
const getUser = async id => { if (!idOK(id)) fail(404,'USER_NOT_FOUND','Không tìm thấy người dùng.'); const u = await User.findOne({_id:id,status:{$ne:'deleted'}}).populate('roles'); if (!u) fail(404,'USER_NOT_FOUND','Không tìm thấy người dùng.'); return u; };
const getRole = async id => { if (!idOK(id)) fail(404,'ROLE_NOT_FOUND','Không tìm thấy vai trò.'); const r=await Role.findById(id); if (!r) fail(404,'ROLE_NOT_FOUND','Không tìm thấy vai trò.'); return r; };
const checkEscalation = (req,permissions) => { if (permissions.some(p=>!req.permissions.includes(p))) fail(403,'PRIVILEGE_ESCALATION','Không thể thao tác với quyền vượt quá quyền của bạn.'); };
const validatePermissions = async list => { if (!Array.isArray(list) || list.some(x=>!str(x))) invalid([issue('permissions','INVALID_VALUE','permissions phải là mảng mã quyền.')]); const found=await Permission.countDocuments({code:{$in:list}}); if (found !== new Set(list).size) fail(400,'PERMISSION_NOT_FOUND','Danh sách chứa quyền không tồn tại.'); return [...new Set(list)]; };
// Ordinary accounts can be updated in one conditional write. The condition also
// covers a role granted concurrently between the permission check and this write.
async function reduceUserAccess(id, update) {
  if (!idOK(id)) fail(404, 'USER_NOT_FOUND', 'Không tìm thấy người dùng.');
  const role = await Role.findOne({ code: 'super-admin' }).select('_id').lean();
  if (!role) fail(500, 'INTERNAL_ERROR', 'Thiếu vai trò hệ thống.');
  const target = { _id: id, status: { $ne: 'deleted' } };
  const options = { new: true, runValidators: true };
  const ordinary = await User.findOneAndUpdate({
    ...target, $or: [{ status: 'locked' }, { roles: { $ne: role._id } }],
  }, update, options).populate('roles');
  if (ordinary) return ordinary;
  if (!await User.exists(target)) fail(404, 'USER_NOT_FOUND', 'Không tìm thấy người dùng.');

  // All reductions affecting an active admin contend on the same role document.
  // MongoDB retries a conflicting transaction with a fresh snapshot.
  return mongoose.connection.transaction(async session => {
    await Role.collection.updateOne({ _id: role._id }, { $inc: { adminRevision: 1 } }, { session });
    const user = await User.findOneAndUpdate(target, update, { ...options, session }).populate('roles');
    if (!user) fail(404, 'USER_NOT_FOUND', 'Không tìm thấy người dùng.');
    const survivor = await User.exists({ status: 'active', roles: role._id }).session(session);
    if (!survivor) fail(409, 'LAST_SUPER_ADMIN', 'Phải còn ít nhất một super-admin đang hoạt động.');
    return user;
  }, { readConcern: { level: 'snapshot' }, writeConcern: { w: 'majority' } });
}
function query(params, allowedSort, defaultSort) {
  const errors = [];
  const page = parseInteger(params.page, 1);
  const limit = parseInteger(params.limit, 10);
  if (!Number.isSafeInteger(page) || page < 1) {
    errors.push(issue('page', 'INVALID_VALUE', 'page phải là số nguyên từ 1.'));
  }
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
    errors.push(issue('limit', 'INVALID_VALUE', 'limit phải từ 1 đến 100.'));
  }
  if (!Number.isSafeInteger((page - 1) * limit) && !errors.length) {
    errors.push(issue('page', 'INVALID_VALUE', 'page quá lớn.'));
  }
  const sort = params.sort ?? defaultSort;
  if (!str(sort) || !allowedSort.includes(sort.replace(/^-/, ''))) {
    errors.push(issue('sort', 'INVALID_VALUE', 'sort không hợp lệ.'));
  }
  if (params.q !== undefined && (!str(params.q) || params.q.trim().length < 2)) {
    errors.push(issue('q', 'INVALID_VALUE', 'q phải có ít nhất 2 ký tự.'));
  }
  return { page, limit, sort, errors };
}

function parseInteger(value, defaultValue) {
  if (value === undefined) return defaultValue;
  return str(value) && /^\d+$/.test(value) ? Number(value) : NaN;
}

function checkQuery(errors) {
  if (errors.length) fail(400, 'INVALID_QUERY_PARAMETER', 'Tham số truy vấn không hợp lệ.', errors);
}
const escapeRegex = s => s.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
const meta = (page,limit,totalItems) => ({page,limit,totalItems,totalPages:Math.max(1,Math.ceil(totalItems/limit))});
const validateUser = (body,creating) => { const errors=[]; keys(body, creating?['email','fullName','phone','password','roleIds']:['email','fullName','phone','status'],errors); body=body||{}; const out={}; if ('email' in body || creating) { if (!str(body.email)||!/^\S+@\S+\.\S+$/.test(body.email.trim())) errors.push(issue('email','INVALID_VALUE','Email không hợp lệ.')); else out.email=body.email.trim().toLowerCase(); } if ('fullName' in body || creating) { if (!str(body.fullName)||body.fullName.trim().length<2||body.fullName.trim().length>100) errors.push(issue('fullName','INVALID_VALUE','Họ tên phải từ 2 đến 100 ký tự.')); else out.fullName=body.fullName.trim(); } if ('phone' in body) { if (body.phone!==null && (!str(body.phone)||!/^\+[1-9]\d{7,14}$/.test(body.phone))) errors.push(issue('phone','INVALID_VALUE','Số điện thoại phải theo định dạng E.164.')); else out.phone=body.phone; } if ('status' in body) { if (!['active','locked'].includes(body.status)) errors.push(issue('status','INVALID_VALUE','Trạng thái không hợp lệ.')); else out.status=body.status; } if (creating && (body.password === undefined || body.password === '')) errors.push(issue('password','REQUIRED','Thiếu mật khẩu.')); else if (creating && (!str(body.password)||!/^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/.test(body.password))) errors.push(issue('password','WEAK_PASSWORD','Mật khẩu cần ít nhất 8 ký tự, chữ hoa, số và ký tự đặc biệt.')); if (creating && 'roleIds' in body && (!Array.isArray(body.roleIds)||body.roleIds.some(x=>!str(x)))) errors.push(issue('roleIds','INVALID_VALUE','roleIds phải là mảng ID.')); if (errors.length) invalid(errors); return out; };
api.post('/auth/tokens',wrap(async(req,res)=>{ const {grantType,email,password}=req.body||{}; const errors=[]; if (grantType!=='password') errors.push(issue('grantType','UNSUPPORTED','grantType phải là password.')); if (!str(email)||!email.trim()) errors.push(issue('email','REQUIRED','Thiếu email.')); if (!str(password)||!password) errors.push(issue('password','REQUIRED','Thiếu mật khẩu.')); if (errors.length) invalid(errors); const u=await User.findOne({email:email.trim().toLowerCase(),status:{$ne:'deleted'}}).select('+passwordHash'); if (!u || !(await bcrypt.compare(password,u.passwordHash))) fail(401,'INVALID_CREDENTIALS','Email hoặc mật khẩu không đúng.'); if(u.status==='locked') fail(403,'ACCOUNT_LOCKED','Tài khoản đã bị khóa.'); u.lastLoginAt=new Date(); await u.save(); const ttl=Number(process.env.ACCESS_TOKEN_TTL||3600); res.set('Cache-Control','no-store').json({tokenType:'Bearer',accessToken:jwt.sign({sub:String(u._id)},process.env.JWT_SECRET,{expiresIn:ttl}),expiresIn:ttl}); }));
const authenticate = wrap(async(req,res,next)=>{ const m=/^Bearer\s+(.+)$/i.exec(req.get('Authorization')||''); if (!m) fail(401,'UNAUTHENTICATED','Vui lòng đăng nhập.'); let payload; try { payload=jwt.verify(m[1],process.env.JWT_SECRET); } catch(e) { fail(401,e.name==='TokenExpiredError'?'TOKEN_EXPIRED':'INVALID_TOKEN','Phiên đăng nhập không hợp lệ hoặc đã hết hạn.'); } if (!idOK(payload.sub)) fail(401,'INVALID_TOKEN','Token không hợp lệ.'); const u=await User.findOne({_id:payload.sub,status:'active'}).populate('roles'); if (!u) fail(401,'INVALID_TOKEN','Người dùng không còn hoạt động.'); req.user=u; req.permissions=perms(u); next(); });
api.get('/me',authenticate,(req,res)=>res.json({...userView(req.user),permissions:req.permissions}));
api.get('/users',requirePermission('users:read'),wrap(async(req,res)=>{ const {page,limit,sort,errors}=query(req.query,['fullName','email','createdAt','lastLoginAt'],'-createdAt'); const filter={status:{$ne:'deleted'}}; if(req.query.status!==undefined) { if(!['active','locked'].includes(req.query.status)) errors.push(issue('status','INVALID_VALUE','Trạng thái không hợp lệ.')); else filter.status=req.query.status; } if(req.query.roleId!==undefined) { if(!idOK(req.query.roleId)) errors.push(issue('roleId','INVALID_VALUE','roleId không hợp lệ.')); else filter.roles=req.query.roleId; } checkQuery(errors); if(req.query.q) filter.$or=[{fullName:{$regex:escapeRegex(req.query.q.trim()),$options:'i'}},{email:{$regex:escapeRegex(req.query.q.trim()),$options:'i'}}]; const [items,total]=await Promise.all([User.find(filter).populate('roles').sort(`${sort} _id`).skip((page-1)*limit).limit(limit),User.countDocuments(filter)]); res.json({data:items.map(userView),meta:meta(page,limit,total)}); }));
api.post('/users',requirePermission('users:create'),wrap(async(req,res)=>{ const data=validateUser(req.body,true); let roles; if ('roleIds' in req.body && !req.permissions.includes('roles:assign')) fail(403,'FORBIDDEN','Bạn không có quyền gán vai trò.'); if (req.body.roleIds?.length) { const ids=[...new Set(req.body.roleIds.map(id=>id.toLowerCase()))]; if(ids.some(x=>!idOK(x))) fail(400,'ROLE_NOT_FOUND','Vai trò không tồn tại.'); roles=await Role.find({_id:{$in:ids}}); if(roles.length!==ids.length) fail(400,'ROLE_NOT_FOUND','Vai trò không tồn tại.'); roles.forEach(r=>checkEscalation(req,r.permissions)); } else { const member=await Role.findOne({code:'member'}); if(!member) fail(500,'INTERNAL_ERROR','Thiếu vai trò mặc định.'); roles=[member]; } const u=await User.create({...data,passwordHash:await bcrypt.hash(req.body.password,10),roles:roles.map(r=>r._id)}); const populated=await getUser(u._id); res.location(`/api/v1/users/${u._id}`).status(201).json(userView(populated)); }));
api.get('/users/:userId',requirePermission('users:read'),wrap(async(req,res)=>res.json(userView(await getUser(req.params.userId)))));
api.patch('/users/:userId', requirePermission('users:update'), wrap(async (req, res) => {
  const data = validateUser(req.body, false);
  if (data.status !== 'locked') {
    const user = await getUser(req.params.userId);
    Object.assign(user, data);
    await user.save();
    return res.json(userView(user));
  }
  if (req.params.userId.toLowerCase() === String(req.user._id)) {
    fail(403, 'SELF_ACTION_FORBIDDEN', 'Không thể tự khóa.');
  }
  const user = await reduceUserAccess(req.params.userId, { $set: data });
  res.json(userView(user));
}));
api.delete('/users/:userId', requirePermission('users:delete'), wrap(async (req, res) => {
  if (req.params.userId.toLowerCase() === String(req.user._id)) {
    fail(403, 'SELF_ACTION_FORBIDDEN', 'Không thể tự xóa.');
  }
  await reduceUserAccess(req.params.userId, { $set: { status: 'deleted' } });
  res.status(204).end();
}));
api.get('/users/:userId/roles',requirePermission('users:read'),wrap(async(req,res)=>{ const u=await getUser(req.params.userId); const data=userView(u).roles; res.json({data,meta:{totalItems:data.length}}); }));
api.put('/users/:userId/roles/:roleId',requirePermission('roles:assign'),wrap(async(req,res)=>{ const u=await getUser(req.params.userId), r=await getRole(req.params.roleId); checkEscalation(req,r.permissions); await User.updateOne({_id:u._id},{$addToSet:{roles:r._id}}); res.status(204).end(); }));
api.delete('/users/:userId/roles/:roleId', requirePermission('roles:assign'), wrap(async (req, res) => {
  const user = await getUser(req.params.userId);
  const role = await getRole(req.params.roleId);
  if (String(user._id) === String(req.user._id)) fail(403, 'SELF_ACTION_FORBIDDEN', 'Không thể tự gỡ vai trò.');
  checkEscalation(req, role.permissions);
  const update = { $pull: { roles: role._id } };
  if (role.code === 'super-admin') await reduceUserAccess(user._id, update);
  else await User.updateOne({ _id: user._id }, update);
  res.status(204).end();
}));
api.get('/roles',requirePermission('roles:read'),wrap(async(req,res)=>{ const {page,limit,sort,errors}=query(req.query,['name','code','createdAt'],'name'); checkQuery(errors); const filter=req.query.q?{$or:[{name:{$regex:escapeRegex(req.query.q.trim()),$options:'i'}},{code:{$regex:escapeRegex(req.query.q.trim()),$options:'i'}}]}:{}; const [items,total]=await Promise.all([Role.find(filter).sort(`${sort} _id`).skip((page-1)*limit).limit(limit),Role.countDocuments(filter)]); res.json({data:await Promise.all(items.map(roleView)),meta:meta(page,limit,total)}); }));
api.post('/roles',requirePermission('roles:create'),wrap(async(req,res)=>{ const b=req.body||{}, errors=[]; keys(b,['code','name','description','permissions'],errors); if(!str(b.code)||!/^[a-z][a-z0-9-]{2,49}$/.test(b.code)) errors.push(issue('code','INVALID_VALUE','Mã vai trò không hợp lệ.')); if(!str(b.name)||b.name.trim().length<2||b.name.trim().length>100) errors.push(issue('name','INVALID_VALUE','Tên phải từ 2 đến 100 ký tự.')); if(b.description!==undefined&&!str(b.description)) errors.push(issue('description','INVALID_VALUE','Mô tả không hợp lệ.')); if(errors.length) invalid(errors); const permissions=await validatePermissions(b.permissions === undefined ? [] : b.permissions); checkEscalation(req,permissions); const r=await Role.create({code:b.code,name:b.name.trim(),description:b.description||'',permissions}); res.location(`/api/v1/roles/${r._id}`).status(201).json(await roleView(r)); }));
api.get('/roles/:roleId',requirePermission('roles:read'),wrap(async(req,res)=>res.json(await roleView(await getRole(req.params.roleId)))));
api.patch('/roles/:roleId',requirePermission('roles:update'),wrap(async(req,res)=>{ const b=req.body||{}, errors=[]; keys(b,['name','description'],errors); if('name' in b&&(!str(b.name)||b.name.trim().length<2||b.name.trim().length>100)) errors.push(issue('name','INVALID_VALUE','Tên phải từ 2 đến 100 ký tự.')); if('description' in b&&!str(b.description)) errors.push(issue('description','INVALID_VALUE','Mô tả không hợp lệ.')); if(errors.length) invalid(errors); const r=await getRole(req.params.roleId); if('name' in b) r.name=b.name.trim(); if('description' in b) r.description=b.description; await r.save(); res.json(await roleView(r)); }));
api.delete('/roles/:roleId',requirePermission('roles:delete'),wrap(async(req,res)=>{ const r=await getRole(req.params.roleId); if(r.isSystem) fail(409,'SYSTEM_ROLE_PROTECTED','Không thể xóa vai trò hệ thống.'); if(await User.exists({roles:r._id,status:{$ne:'deleted'}})) fail(409,'ROLE_IN_USE','Vai trò đang được sử dụng.'); await r.deleteOne(); res.status(204).end(); }));
api.get('/roles/:roleId/permissions',requirePermission('roles:read'),wrap(async(req,res)=>{ const r=await getRole(req.params.roleId); const list=await Permission.find({code:{$in:r.permissions}}).sort({resource:1,code:1}); res.json({data:list.map(permissionView),meta:{totalItems:list.length}}); }));
api.put('/roles/:roleId/permissions',requirePermission('roles:update'),wrap(async(req,res)=>{ const errors=[]; keys(req.body,['permissions'],errors); if(errors.length) invalid(errors); const r=await getRole(req.params.roleId); if(r.isSystem) fail(409,'SYSTEM_ROLE_PROTECTED','Không thể thay quyền của vai trò hệ thống.'); const list=await validatePermissions(req.body?.permissions); checkEscalation(req,[...r.permissions.filter(p=>!list.includes(p)),...list.filter(p=>!r.permissions.includes(p))]); r.permissions=list; await r.save(); res.json(await roleView(r)); }));
api.get('/permissions',requirePermission('permissions:read'),wrap(async(req,res)=>{ const { resource } = req.query; if (resource !== undefined && (!str(resource) || !resource.trim())) checkQuery([issue('resource','INVALID_VALUE','resource phải là chuỗi không rỗng.')]); const filter=resource ? {resource} : {}; const data=(await Permission.find(filter).sort({resource:1,code:1})).map(permissionView); res.json({data,meta:{totalItems:data.length}}); }));
app.use('/api/v1',api);
app.use((req,res,next)=>next(new HttpError(404,'ENDPOINT_NOT_FOUND','Endpoint không tồn tại.')));
app.use((err,req,res,next)=>{ let e=err; if(err.type==='entity.parse.failed') e=new HttpError(400,'MALFORMED_JSON','JSON không hợp lệ.'); else if(err.code===11000) { const role=!!err.keyPattern?.code; e=new HttpError(409,role?'ROLE_CODE_EXISTS':'EMAIL_ALREADY_EXISTS',role?'Mã vai trò đã tồn tại.':'Email đã tồn tại.'); } else if(!(err instanceof HttpError)) { console.error(err); e=new HttpError(500,'INTERNAL_ERROR','Lỗi máy chủ.'); } const error={code:e.code,message:e.message}; if(e.details) error.details=e.details; res.status(e.status).json({error}); });
async function start(){ if(!process.env.MONGODB_URI||!process.env.JWT_SECRET) throw new Error('Cần cấu hình MONGODB_URI và JWT_SECRET.'); await mongoose.connect(process.env.MONGODB_URI); await Promise.all([User.init(), Role.init(), Permission.init()]); app.listen(Number(process.env.PORT||3001),()=>console.log('API đang chạy tại cổng '+(process.env.PORT||3001))); }
if(require.main===module) start().catch(err=>{console.error(err.message);process.exitCode=1;});
module.exports=app;
