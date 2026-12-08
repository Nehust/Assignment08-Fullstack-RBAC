const mongoose = require('mongoose');
const { Schema } = mongoose;
const permissionSchema = new Schema({ code: { type: String, unique: true, required: true }, resource: String, action: String, description: String }, { versionKey: false });
const roleSchema = new Schema({ code: { type: String, unique: true, required: true }, name: { type: String, required: true }, description: { type: String, default: '' }, isSystem: { type: Boolean, default: false }, permissions: { type: [String], default: [] } }, { timestamps: true, versionKey: false });
const userSchema = new Schema({ email: { type: String, unique: true, required: true }, fullName: { type: String, required: true }, phone: { type: String, default: null }, passwordHash: { type: String, required: true, select: false }, status: { type: String, enum: ['active', 'locked', 'deleted'], default: 'active' }, roles: [{ type: Schema.Types.ObjectId, ref: 'Role' }], lastLoginAt: { type: Date, default: null } }, { timestamps: true, versionKey: false });
module.exports = { Permission: mongoose.model('Permission', permissionSchema), Role: mongoose.model('Role', roleSchema), User: mongoose.model('User', userSchema) };
