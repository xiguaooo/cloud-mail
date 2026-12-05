import http from '@/axios/index.js';

export function oauthLinuxDoLogin(code, redirectUri) {
    return http.post('/oauth/linuxDo/login',{code, redirectUri})
}

export function oauthGithubLogin(code, redirectUri) {
    return http.post('/oauth/github/login',{code, redirectUri})
}

export function oauthGoogleLogin(code, redirectUri) {
    return http.post('/oauth/google/login',{code, redirectUri})
}

// 奇珀通行证：获取授权地址（含 state / PKCE / nonce）
export function kipoLoginUrl() {
    return http.get('/oauth/kipo/login')
}

// 奇珀通行证：用一次性票据换取登录态
export function kipoLoginByTicket(ticket) {
    return http.post('/oauth/kipo/loginByTicket', {ticket})
}

// 奇珀通行证是否已启用
export function kipoStatus() {
    return http.get('/oauth/kipo/status')
}