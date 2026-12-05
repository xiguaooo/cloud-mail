import BizError from '../error/biz-error';
import orm from '../entity/orm';
import user from '../entity/user';
import perm from '../entity/perm';
import role from '../entity/role';
import rolePerm from '../entity/role-perm';
import account from '../entity/account';
import { and, eq, inArray, sql } from 'drizzle-orm';
import userService from './user-service';
import accountService from './account-service';
import cryptoUtils from '../utils/crypto-utils';
import emailUtils from '../utils/email-utils';
import verifyUtils from '../utils/verify-utils';
import KvConst from '../const/kv-const';
import { t } from '../i18n/i18n';
import {
	base64urlDecode,
	decoder,
	encoder,
	pkceChallenge,
	randomToken,
} from '../utils/kipo-utils';
import { isDel } from '../const/entity-const';

const KIPO_ROLE_KEY = 'kipo';
const KIPO_ROLE_NAME = 'Kipo 用户';
const KIPO_SEND_COUNT = 50;

const KIPO_PERM_KEYS = [
	'email:send',
	'email:delete',
	'account:add',
	'account:query',
	'account:delete',
];

const kipoService = {

	async provision(c, params) {

		const { email, password, display_name, sync_only } = params;

		if (!verifyUtils.isEmail(email)) {
			throw new BizError('邮箱格式不正确');
		}

		if (!c.env.domain.includes(emailUtils.getDomain(email))) {
			throw new BizError('邮箱域名不在允许范围内');
		}

		const roleRow = await this.ensureRole(c);

		const existing = await userService.selectByEmailIncludeDel(c, email);

		if (existing) {

			if (existing.isDel === isDel.DELETE) {
				throw new BizError('该邮箱已被删除，无法自动开通');
			}

			if (existing.type !== roleRow.roleId) {
				await orm(c).update(user).set({ type: roleRow.roleId }).where(eq(user.userId, existing.userId)).run();
			}

			if (!sync_only || password) {
				await this.setPassword(c, existing.userId, password);
			}

			await this.ensureAccount(c, existing.userId, email, display_name);

			return { created: false, user_id: existing.userId, email };
		}

		if (!password || password.length < 6) {
			throw new BizError('初始密码长度不足');
		}

		const { salt, hash } = await cryptoUtils.hashPassword(password);
		const userId = await userService.insert(c, {
			email,
			regKeyId: 0,
			password: hash,
			salt,
			type: roleRow.roleId,
		});

		await this.ensureAccount(c, userId, email, display_name);
		await userService.updateUserInfo(c, userId, true);

		return { created: true, user_id: userId, email };
	},

	async ensureAccount(c, userId, email, displayName) {

		const accountRow = await accountService.selectByEmailIncludeDel(c, email);

		if (accountRow) {
			if (accountRow.userId !== userId) {
				await orm(c)
					.update(account)
					.set({ userId })
					.where(sql`email = ${email}`)
					.run();
			}
			return;
		}

		await accountService.insert(c, {
			userId,
			email,
			name: displayName || emailUtils.getName(email),
		});
	},

	async setPassword(c, userId, password) {

		if (!password) {
			throw new BizError('缺少密码');
		}
		if (password.length < 6) {
			throw new BizError('密码长度不足');
		}
		if (password.length > 30) {
			throw new BizError('密码长度超出限制');
		}

		const { salt, hash } = await cryptoUtils.hashPassword(password);
		await orm(c).update(user).set({ password: hash, salt }).where(eq(user.userId, userId)).run();

		// 密码变更后强制下线该用户已有会话
		await c.env.kv.delete(KvConst.AUTH_INFO + userId);
	},

	async ensureRole(c) {

		let roleRow = await orm(c).select().from(role).where(eq(role.key, KIPO_ROLE_KEY)).get();

		if (!roleRow) {
			roleRow = await orm(c).insert(role).values({
				name: KIPO_ROLE_NAME,
				key: KIPO_ROLE_KEY,
				description: '由奇珀通行证自动开通的邮箱用户',
				banEmail: '',
				banEmailType: 0,
				availDomain: (c.env.domain || []).join(','),
				sort: 0,
				isDefault: 0,
				sendCount: KIPO_SEND_COUNT,
				sendType: 'count',
				accountCount: 0,
			}).returning().get();
		}

		const permRows = await orm(c)
			.select({ permId: perm.permId })
			.from(perm)
			.where(inArray(perm.permKey, KIPO_PERM_KEYS))
			.all();

		if (permRows.length > 0) {
			const existingPerms = await orm(c)
				.select({ permId: rolePerm.permId })
				.from(rolePerm)
				.where(eq(rolePerm.roleId, roleRow.roleId))
				.all();

			const owned = new Set(existingPerms.map((row) => row.permId));
			const missing = permRows
				.filter((row) => !owned.has(row.permId))
				.map((row) => ({ permId: row.permId, roleId: roleRow.roleId }));

			if (missing.length > 0) {
				await orm(c).insert(rolePerm).values(missing).run();
			}
		}

		return roleRow;
	},

	async listKipoUsers(c) {
		const roleRow = await orm(c).select().from(role).where(eq(role.key, KIPO_ROLE_KEY)).get();
		if (!roleRow) return [];
		return orm(c)
			.select({
				userId: user.userId,
				email: user.email,
				status: user.status,
				createTime: user.createTime,
			})
			.from(user)
			.where(and(eq(user.type, roleRow.roleId), eq(user.isDel, isDel.NORMAL)))
			.all();
	},

	// ---- 奇珀通行证 SSO ----

	TICKET_TTL_SECONDS: 120,
	STATE_TTL_SECONDS: 600,

	async createAuthorizeUrl(c) {

		const verifier = randomToken(32);
		const nonce = randomToken(16);
		const state = randomToken(16);

		await c.env.kv.put(
			KvConst.KIPO_OAUTH_STATE + state,
			JSON.stringify({ verifier, nonce, createdAt: Date.now() }),
			{ expirationTtl: this.STATE_TTL_SECONDS },
		);

		const url = new URL(`${this.passportOrigin(c)}/oauth/authorize`);
		url.searchParams.set('client_id', this.clientId(c));
		url.searchParams.set('response_type', 'code');
		url.searchParams.set('scope', 'openid profile email');
		url.searchParams.set('redirect_uri', this.callbackUrl(c));
		url.searchParams.set('state', state);
		url.searchParams.set('nonce', nonce);
		url.searchParams.set('code_challenge', await pkceChallenge(verifier));
		url.searchParams.set('code_challenge_method', 'S256');

		return { url: url.toString(), state };
	},

	async completeAuthorize(c, params) {

		const { code, state } = params;

		if (!code || !state) {
			throw new BizError('缺少授权码或 state');
		}

		const stateKey = KvConst.KIPO_OAUTH_STATE + state;
		const stateRaw = await c.env.kv.get(stateKey, { type: 'json' });
		if (!stateRaw) {
			throw new BizError('登录请求已过期，请重试');
		}
		await c.env.kv.delete(stateKey);

		const tokenRes = await fetch(`${this.passportOrigin(c)}/api/v1/oauth/token`, {
			method: 'POST',
			headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
			body: new URLSearchParams({
				grant_type: 'authorization_code',
				code,
				redirect_uri: this.callbackUrl(c),
				client_id: this.clientId(c),
				code_verifier: stateRaw.verifier,
			}).toString(),
		});

		if (!tokenRes.ok) {
			const err = await tokenRes.json().catch(() => ({}));
			throw new BizError(err.error_description || err.error || '换取令牌失败');
		}

		const tokens = await tokenRes.json();

		if (!tokens.id_token) {
			throw new BizError('奇珀通行证未返回 id_token');
		}

		const claims = await this.verifyIdToken(c, tokens.id_token, stateRaw.nonce);

		const email = claims.email;
		if (!email) {
			throw new BizError('授权信息中缺少邮箱');
		}

		if (!c.env.domain.includes(emailUtils.getDomain(email))) {
			throw new BizError('邮箱域名不在允许范围内');
		}

		// 邮箱必须已由奇珀通行证开通，SSO 不负责创建账号
		const userRow = await userService.selectByEmailIncludeDel(c, email);
		if (!userRow || userRow.isDel === isDel.DELETE) {
			throw new BizError(t('kipoNotProvisioned'));
		}

		const accountRow = await accountService.selectByEmailIncludeDel(c, email);
		if (!accountRow || accountRow.isDel === isDel.DELETE) {
			await this.ensureAccount(c, userRow.userId, email, claims.name);
		}

		const ticket = randomToken(32);
		await c.env.kv.put(
			KvConst.KIPO_LOGIN_TICKET + ticket,
			JSON.stringify({ userId: userRow.userId, email, name: claims.name || null }),
			{ expirationTtl: this.TICKET_TTL_SECONDS },
		);

		return { ticket };
	},

	async consumeTicket(c, ticket) {

		if (!ticket) {
			throw new BizError('缺少登录票据');
		}

		const key = KvConst.KIPO_LOGIN_TICKET + ticket;
		const raw = await c.env.kv.get(key, { type: 'json' });
		if (!raw) {
			throw new BizError('登录票据无效或已过期');
		}
		await c.env.kv.delete(key);

		const userRow = await userService.selectByIdIncludeDel(c, raw.userId);
		if (!userRow || userRow.isDel === isDel.DELETE) {
			throw new BizError('账号不存在');
		}

		return userRow;
	},

	async verifyIdToken(c, idToken, expectedNonce) {

		const parts = String(idToken).split('.');
		if (parts.length !== 3) {
			throw new BizError('id_token 格式不正确');
		}

		const [headerPart, payloadPart, signaturePart] = parts;

		const header = JSON.parse(decoder.decode(base64urlDecode(headerPart)));
		if (header.alg !== 'ES256') {
			throw new BizError('id_token 算法不受支持');
		}

		const keys = await this.getJwks(c);
		const jwk = keys.find((item) => item.kid === header.kid) || (keys.length === 1 ? keys[0] : null);
		if (!jwk) {
			throw new BizError('未找到匹配的公钥');
		}

		const publicKey = await crypto.subtle.importKey(
			'jwk',
			{ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y },
			{ name: 'ECDSA', namedCurve: 'P-256' },
			false,
			['verify'],
		);

		const valid = await crypto.subtle.verify(
			{ name: 'ECDSA', hash: 'SHA-256' },
			publicKey,
			base64urlDecode(signaturePart),
			encoder.encode(`${headerPart}.${payloadPart}`),
		).catch(() => false);

		if (!valid) {
			throw new BizError('id_token 签名无效');
		}

		const claims = JSON.parse(decoder.decode(base64urlDecode(payloadPart)));

		const expectedIssuer = this.passportOrigin(c);
		if (claims.iss !== expectedIssuer) {
			throw new BizError('id_token 签发方不匹配');
		}

		const audList = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
		if (!audList.includes(this.clientId(c))) {
			throw new BizError('id_token 受众不匹配');
		}

		const now = Math.floor(Date.now() / 1000);
		if (claims.exp && claims.exp < now) {
			throw new BizError('id_token 已过期');
		}

		if (expectedNonce && claims.nonce !== expectedNonce) {
			throw new BizError('id_token nonce 校验失败');
		}

		return claims;
	},

	passportOrigin(c) {
		const base = c.env.kipo_passport_url || 'https://passport.kipo.dpdns.org';
		return base.replace(/\/+$/, '');
	},

	clientId(c) {
		return c.env.kipo_client_id || 'kipo-cloudmail';
	},

	callbackUrl(c) {
		if (c.env.kipo_callback_url) return c.env.kipo_callback_url;
		return `${c.env.domainUrl || ''}/api/oauth/kipo/callback`;
	},

	async getJwks(c) {
		const res = await fetch(`${this.passportOrigin(c)}/.well-known/jwks.json`, {
			headers: { Accept: 'application/json' },
		});
		if (!res.ok) {
			throw new BizError(`无法获取奇珀通行证公钥（HTTP ${res.status}）`, 502);
		}
		const json = await res.json();
		if (!Array.isArray(json.keys) || json.keys.length === 0) {
			throw new BizError('奇珀通行证未发布公钥', 502);
		}
		return json.keys;
	},
};

export default kipoService;
export { KIPO_ROLE_KEY, KIPO_ROLE_NAME, KIPO_PERM_KEYS };