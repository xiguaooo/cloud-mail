import app from '../hono/hono';
import result from '../model/result';
import publicService from '../service/public-service';
import kipoService from '../service/kipo-service';
import { verifyKipoServiceToken } from '../utils/kipo-utils';

app.post('/public/genToken', async (c) => {
	const data = await publicService.genToken(c, await c.req.json());
	return c.json(result.ok(data));
});

app.post('/public/emailList', async (c) => {
	const list = await publicService.emailList(c, await c.req.json());
	return c.json(result.ok(list));
});

app.post('/public/addUser', async (c) => {
	await publicService.addUser(c, await c.req.json());
	return c.json(result.ok());
});

// 奇珀通行证服务接口：仅接受奇珀签发的服务 JWT（ES256），不走共享 token
app.post('/public/kipo/provision', async (c) => {
	await verifyKipoServiceToken(c, c.req.header('Authorization'));
	const data = await kipoService.provision(c, await c.req.json());
	return c.json(result.ok(data));
});