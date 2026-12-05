import app from '../hono/hono';
import result from '../model/result';
import kipoService from '../service/kipo-service';
import loginService from '../service/login-service';
import userService from '../service/user-service';
import BizError from '../error/biz-error';
import { t } from '../i18n/i18n';

// 获取奇珀授权地址（含 state / PKCE / nonce，写入 KV）
app.get('/oauth/kipo/login', async (c) => {
	const data = await kipoService.createAuthorizeUrl(c);
	return c.json(result.ok(data));
});

// 奇珀回调：用一次性票据换登录态，然后 302 回前端登录页
app.get('/oauth/kipo/callback', async (c) => {
	const { code, state } = c.req.query();
	const webUrl = c.env.kipo_web_url || c.req.header('origin') || '/';

	try {
		const data = await kipoService.completeAuthorize(c, { code, state });
		return c.redirect(302, `${webUrl}/login?kipo_ticket=${encodeURIComponent(data.ticket)}`);
	} catch (e) {
		console.error('kipo callback failed:', e.message);
		return c.redirect(302, `${webUrl}/login?kipo_error=${encodeURIComponent(e.message)}`);
	}
});

// 浏览器跳转回前端后，用票据换取 Cloudmail JWT
app.post('/oauth/kipo/loginByTicket', async (c) => {
	const { ticket } = await c.req.json();
	const userRow = await kipoService.consumeTicket(c, ticket);

	const jwtToken = await loginService.login(c, { email: userRow.email, password: null }, true);
	const userInfo = await userService.loginUserInfo(c, userRow.userId);

	return c.json(result.ok({ userInfo, token: jwtToken }));
});

// 确认奇珀通行证集成是否可用（前端据此显示按钮）
app.get('/oauth/kipo/status', async (c) => {
	if (!c.env.kipo_passport_url) {
		throw new BizError(t('kipoNotEnabled'));
	}
	return c.json(result.ok({
		enabled: true,
		issuer: kipoService.passportOrigin(c),
		clientId: kipoService.clientId(c),
	}));
});