import BizError from '../error/biz-error';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const JWKS_TTL_MS = 10 * 60 * 1000;

let jwksCache = { keys: [], fetchedAt: 0 };

export function base64url(input) {
	const str = btoa(String.fromCharCode(...new Uint8Array(input)));
	return str.replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

export function base64urlDecode(str) {
	let value = String(str).replace(/-/g, '+').replace(/_/g, '/');
	while (value.length % 4) value += '=';
	return Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
}

function passportOrigin(c) {
	const base = c.env.kipo_passport_url || 'https://passport.kipo.dpdns.org';
	return base.replace(/\/+$/, '');
}

function audienceOf(c) {
	return c.env.kipo_audience || c.env.kipo_client_id || 'kipo-cloudmail';
}

export function kipoEnabled(c) {
	return Boolean(c.env.kipo_passport_url);
}

async function getJwks(c) {
	const now = Date.now();
	if (jwksCache.keys.length && now - jwksCache.fetchedAt < JWKS_TTL_MS) {
		return jwksCache.keys;
	}
	const res = await fetch(`${passportOrigin(c)}/.well-known/jwks.json`, {
		headers: { Accept: 'application/json' },
	});
	if (!res.ok) {
		throw new BizError(`无法获取奇珀通行证公钥（HTTP ${res.status}）`, 502);
	}
	const json = await res.json();
	const keys = Array.isArray(json.keys) ? json.keys : [];
	if (keys.length === 0) {
		throw new BizError('奇珀通行证未发布公钥', 502);
	}
	jwksCache = { keys, fetchedAt: now };
	return keys;
}

export function resetJwksCache() {
	jwksCache = { keys: [], fetchedAt: 0 };
}

/**
 * 校验奇珀通行证签发的服务 JWT（ES256 / typ=kipo-svc+jwt）
 * 校验项：签名、alg、typ、iss、aud、exp
 */
export async function verifyKipoServiceToken(c, token) {
	if (!token) {
		throw new BizError('缺少奇珀通行证服务令牌', 401);
	}
	const raw = String(token).replace(/^Bearer\s+/i, '').trim();
	const parts = raw.split('.');
	if (parts.length !== 3) {
		throw new BizError('服务令牌格式不正确', 401);
	}

	const [headerPart, payloadPart, signaturePart] = parts;

	let header;
	let payload;
	try {
		header = JSON.parse(decoder.decode(base64urlDecode(headerPart)));
		payload = JSON.parse(decoder.decode(base64urlDecode(payloadPart)));
	} catch (e) {
		throw new BizError('服务令牌解析失败', 401);
	}

	if (header.alg !== 'ES256') {
		throw new BizError('服务令牌算法不受支持', 401);
	}
	if (header.typ !== 'kipo-svc+jwt') {
		throw new BizError('令牌类型不匹配', 401);
	}

	const keys = await getJwks(c);
	const jwk = keys.find((item) => item.kid === header.kid) || (keys.length === 1 ? keys[0] : null);
	if (!jwk) {
		resetJwksCache();
		throw new BizError('未找到匹配的服务令牌公钥', 401);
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
		throw new BizError('服务令牌签名无效', 401);
	}

	const expectedIssuer = (c.env.kipo_issuer || passportOrigin(c)).replace(/\/+$/, '');
	if (payload.iss !== expectedIssuer) {
		throw new BizError('服务令牌签发方不匹配', 401);
	}

	const audience = audienceOf(c);
	const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
	if (!audList.includes(audience)) {
		throw new BizError('服务令牌受众不匹配', 401);
	}

	const now = Math.floor(Date.now() / 1000);
	if (payload.exp && payload.exp < now) {
		throw new BizError('服务令牌已过期', 401);
	}
	if (payload.nbf && payload.nbf > now + 30) {
		throw new BizError('服务令牌尚未生效', 401);
	}

	if (!payload.sub || !payload.email) {
		throw new BizError('服务令牌载荷不完整', 401);
	}

	return payload;
}

export function pkceChallenge(verifier) {
	return crypto.subtle
		.digest('SHA-256', encoder.encode(verifier))
		.then((buf) => base64url(buf));
}

export function randomToken(bytes = 32) {
	const array = new Uint8Array(bytes);
	crypto.getRandomValues(array);
	return base64url(array);
}

export { encoder, decoder };