const encoder = new TextEncoder();

const PBKDF2_PREFIX = 'pbkdf2$';
const PBKDF2_ITERATIONS = 210000;
const PBKDF2_KEY_LENGTH = 32;

function toBase64(buffer) {
	return btoa(String.fromCharCode(...new Uint8Array(buffer)));
}

function fromBase64(value) {
	return Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
}

function timingSafeEqual(a, b) {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) {
		diff |= a[i] ^ b[i];
	}
	return diff === 0;
}

const saltHashUtils = {

	generateSalt(length = 16) {
		const array = new Uint8Array(length);
		crypto.getRandomValues(array);
		return toBase64(array);
	},

	async pbkdf2(password, salt, iterations) {
		const keyMaterial = await crypto.subtle.importKey(
			'raw',
			encoder.encode(password),
			'PBKDF2',
			false,
			['deriveBits'],
		);
		const bits = await crypto.subtle.deriveBits(
			{
				name: 'PBKDF2',
				salt,
				iterations,
				hash: 'SHA-256',
			},
			keyMaterial,
			PBKDF2_KEY_LENGTH * 8,
		);
		return new Uint8Array(bits);
	},

	/**
	 * 生成密码哈希。
	 * 新格式全部写入 password 字段：pbkdf2$<iterations>$<saltB64>$<hashB64>
	 * salt 列保留为空以兼容 NOT NULL 约束。
	 */
	async hashPassword(password) {
		const salt = fromBase64(this.generateSalt());
		const dk = await this.pbkdf2(password, salt, PBKDF2_ITERATIONS);
		return { salt: '', hash: `${PBKDF2_PREFIX}${PBKDF2_ITERATIONS}$${toBase64(salt)}$${toBase64(dk)}` };
	},

	/** 旧格式：base64(SHA-256(salt + password)) */
	async genHashPassword(password, salt) {
		const data = encoder.encode(salt + password);
		const hashBuffer = await crypto.subtle.digest('SHA-256', data);
		return toBase64(hashBuffer);
	},

	isLegacyHash(storedHash) {
		return typeof storedHash === 'string' && !storedHash.startsWith(PBKDF2_PREFIX);
	},

	needsRehash(storedHash) {
		return this.isLegacyHash(storedHash);
	},

	async verifyPassword(inputPassword, salt, storedHash) {
		if (typeof storedHash !== 'string' || !storedHash) {
			return false;
		}

		if (!storedHash.startsWith(PBKDF2_PREFIX)) {
			const hash = await this.genHashPassword(inputPassword, salt);
			return hash === storedHash;
		}

		const parts = storedHash.split('$');
		if (parts.length !== 4) {
			return false;
		}

		const iterations = Number(parts[1]);
		if (!Number.isInteger(iterations) || iterations < 1000 || iterations > 2000000) {
			return false;
		}

		let saltBytes;
		let expected;
		try {
			saltBytes = fromBase64(parts[2]);
			expected = fromBase64(parts[3]);
		} catch (e) {
			return false;
		}
		if (saltBytes.length < 8 || expected.length < 16) {
			return false;
		}

		const dk = await this.pbkdf2(inputPassword, saltBytes, iterations);
		return timingSafeEqual(dk, expected);
	},

	genRandomPwd(length = 8) {
		const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
		let result = '';
		for (let i = 0; i < length; i++) {
			result += chars.charAt(Math.floor(Math.random() * chars.length));
		}
		return result;
	}
};

export default saltHashUtils;