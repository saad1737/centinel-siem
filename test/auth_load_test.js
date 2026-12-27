import http from 'k6/http';
import { check, group, sleep } from 'k6';
import { Counter, Rate, Trend } from 'k6/metrics';
import encoding from 'k6/encoding';

/*
 * Centinel SIEM — Auth (/register & /login) Load & Correctness Test (k6)
 *
 * Environment variables:
 *   BASE_URL       Target server URL (default: http://127.0.0.1:8765)
 *   PROFILE        smoke | load | stress | soak (default: load)
 *   PRELOAD_USERS  Number of users seeded in setup() for login concurrency
 *   TEST_PREFIX    Prefix for generated usernames (default: k6_<timestamp>)
 */

const BASE_URL = (__ENV.BASE_URL || 'http://127.0.0.1:8765').replace(/\/+$/, '');
const PROFILE = (__ENV.PROFILE || 'load').toLowerCase();
const TEST_PREFIX = __ENV.TEST_PREFIX || `k6_${Date.now()}`;
const DEFAULT_PRELOAD = PROFILE === 'smoke' ? 10 : PROFILE === 'stress' ? 60 : 40;
const PRELOAD_USERS = Math.max(2, parseInt(__ENV.PRELOAD_USERS || String(DEFAULT_PRELOAD), 10));

// Custom metrics
const registerDuration = new Trend('centinel_register_duration', true);
const loginDuration = new Trend('centinel_login_duration', true);
const duplicateDuration = new Trend('centinel_duplicate_register_duration', true);
const badLoginDuration = new Trend('centinel_invalid_login_duration', true);

const registerSuccessRate = new Rate('centinel_register_success');
const loginSuccessRate = new Rate('centinel_login_success');
const negativeChecksRate = new Rate('centinel_negative_checks_passed');

const tokensIssued = new Counter('centinel_tokens_issued');
const dbUnavailable503 = new Counter('centinel_db_unavailable_503');
const serverErrors5xx = new Counter('centinel_server_errors_5xx');

const JSON_HEADERS = { 'Content-Type': 'application/json' };
const EXPECT_400 = http.expectedStatuses(400);
const EXPECT_401 = http.expectedStatuses(401);
const EXPECT_409 = http.expectedStatuses(409);

function buildScenarios(profile) {
    if (profile === 'smoke') {
        return {
            registration_flow: {
                executor: 'per-vu-iterations',
                exec: 'registrationFlow',
                vus: 2,
                iterations: 3,
                maxDuration: '30s',
            },
            login_load: {
                executor: 'per-vu-iterations',
                exec: 'loginLoad',
                vus: 3,
                iterations: 4,
                maxDuration: '30s',
            },
            negative_cases: {
                executor: 'per-vu-iterations',
                exec: 'negativeCases',
                vus: 1,
                iterations: 2,
                maxDuration: '30s',
            },
            ui_and_health: {
                executor: 'per-vu-iterations',
                exec: 'uiAndHealthProbe',
                vus: 1,
                iterations: 2,
                maxDuration: '30s',
            },
        };
    }

    if (profile === 'stress') {
        return {
            registration_flow: {
                executor: 'ramping-vus',
                exec: 'registrationFlow',
                startVUs: 2,
                stages: [
                    { duration: '20s', target: 8 },
                    { duration: '40s', target: 16 },
                    { duration: '30s', target: 20 },
                    { duration: '15s', target: 0 },
                ],
                gracefulRampDown: '10s',
            },
            login_load: {
                executor: 'ramping-vus',
                exec: 'loginLoad',
                startVUs: 4,
                stages: [
                    { duration: '20s', target: 16 },
                    { duration: '40s', target: 32 },
                    { duration: '30s', target: 40 },
                    { duration: '15s', target: 0 },
                ],
                gracefulRampDown: '10s',
            },
            negative_cases: {
                executor: 'constant-vus',
                exec: 'negativeCases',
                vus: 4,
                duration: '90s',
            },
            ui_and_health: {
                executor: 'constant-arrival-rate',
                exec: 'uiAndHealthProbe',
                rate: 5,
                timeUnit: '1s',
                duration: '90s',
                preAllocatedVUs: 2,
                maxVUs: 6,
            },
        };
    }

    if (profile === 'soak') {
        return {
            registration_flow: {
                executor: 'constant-vus',
                exec: 'registrationFlow',
                vus: 3,
                duration: '5m',
            },
            login_load: {
                executor: 'constant-vus',
                exec: 'loginLoad',
                vus: 8,
                duration: '5m',
            },
            negative_cases: {
                executor: 'constant-vus',
                exec: 'negativeCases',
                vus: 2,
                duration: '5m',
            },
            ui_and_health: {
                executor: 'constant-arrival-rate',
                exec: 'uiAndHealthProbe',
                rate: 2,
                timeUnit: '1s',
                duration: '5m',
                preAllocatedVUs: 2,
                maxVUs: 4,
            },
        };
    }

    // Default: 'load'
    return {
        registration_flow: {
            executor: 'ramping-vus',
            exec: 'registrationFlow',
            startVUs: 1,
            stages: [
                { duration: '15s', target: 4 },
                { duration: '45s', target: 6 },
                { duration: '15s', target: 0 },
            ],
            gracefulRampDown: '10s',
        },
        login_load: {
            executor: 'ramping-vus',
            exec: 'loginLoad',
            startVUs: 2,
            stages: [
                { duration: '15s', target: 8 },
                { duration: '45s', target: 12 },
                { duration: '15s', target: 0 },
            ],
            gracefulRampDown: '10s',
        },
        negative_cases: {
            executor: 'constant-vus',
            exec: 'negativeCases',
            vus: 2,
            duration: '65s',
        },
        ui_and_health: {
            executor: 'constant-arrival-rate',
            exec: 'uiAndHealthProbe',
            rate: 3,
            timeUnit: '1s',
            duration: '65s',
            preAllocatedVUs: 2,
            maxVUs: 4,
        },
    };
}

export const options = {
    setupTimeout: '120s',
    scenarios: buildScenarios(PROFILE),
    thresholds: {
        http_req_failed: [PROFILE === 'stress' ? 'rate<0.05' : 'rate<0.01'],
        centinel_register_success: [PROFILE === 'stress' ? 'rate>0.95' : 'rate>0.99'],
        centinel_login_success: [PROFILE === 'stress' ? 'rate>0.95' : 'rate>0.99'],
        centinel_negative_checks_passed: ['rate>0.99'],
        centinel_server_errors_5xx: ['count==0'],
        // Argon2id (OPSLIMIT_INTERACTIVE) is intentionally CPU-heavy; tune if testing on low-core hosts.
        centinel_register_duration: [PROFILE === 'stress' ? 'p(95)<4000' : 'p(95)<2000'],
        centinel_login_duration: [PROFILE === 'stress' ? 'p(95)<4000' : 'p(95)<2000'],
        'http_req_duration{endpoint:health}': ['p(95)<250'],
    },
};

function trackServerStatus(res) {
    if (res.status === 503) {
        dbUnavailable503.add(1);
    }
    if (res.status >= 500) {
        serverErrors5xx.add(1);
    }
}

function decodeJwtPayload(token) {
    if (typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    try {
        const decoded = encoding.b64decode(parts[1], 'rawurl', 's');
        return JSON.parse(decoded);
    } catch {
        return null;
    }
}

function safeJson(res) {
    try {
        return res.json();
    } catch {
        return null;
    }
}

export function setup() {
    const health = http.get(`${BASE_URL}/health`, { tags: { endpoint: 'health' } });
    const healthOk = check(health, {
        'setup: GET /health returns 200': r => r.status === 200,
        'setup: GET /health body is ok': r => {
            const body = safeJson(r);
            return body !== null && body.status === 'ok';
        },
    });
    if (!healthOk) {
        throw new Error(`Centinel engine health check failed at ${BASE_URL}/health (status=${health.status})`);
    }

    // Seed a pool of pre-registered users in parallel batches so login_load has real credentials
    const seededUsers = [];
    const batchSize = 8;

    for (let start = 0; start < PRELOAD_USERS; start += batchSize) {
        const requests = [];
        const batchUsers = [];
        const end = Math.min(start + batchSize, PRELOAD_USERS);

        for (let i = start; i < end; i++) {
            const username = `${TEST_PREFIX}_seed_${i}`;
            const password = `CentinelPass!${i}_${TEST_PREFIX.slice(-4)}`;
            batchUsers.push({ username, password });
            requests.push([
                'POST',
                `${BASE_URL}/register`,
                JSON.stringify({ username, password }),
                { headers: JSON_HEADERS, tags: { endpoint: 'register_setup' } },
            ]);
        }

        const responses = http.batch(requests);
        for (let j = 0; j < responses.length; j++) {
            const res = responses[j];
            if (res.status === 201) {
                const body = safeJson(res);
                seededUsers.push({
                    username: batchUsers[j].username,
                    password: batchUsers[j].password,
                    user_id: body ? body.user_id : null,
                });
            }
        }
    }

    if (seededUsers.length === 0) {
        throw new Error(
            `setup() could not seed any users via POST ${BASE_URL}/register. ` +
            'Ensure centinel-engine was started with -d <postgres_conninfo> and centinel.users exists.'
        );
    }

    return {
        runId: TEST_PREFIX,
        users: seededUsers,
    };
}

// Scenario 1: Full register -> immediate login round-trip with JWT claim validation
export function registrationFlow(data) {
    const uniqueSuffix = `${__VU}_${__ITER}_${Math.floor(Math.random() * 1e6)}`;
    const username = `${data.runId}_reg_${uniqueSuffix}`;
    const password = `RegSecret#${uniqueSuffix}`;

    group('register_then_login', () => {
        const regRes = http.post(
            `${BASE_URL}/register`,
            JSON.stringify({ username, password }),
            { headers: JSON_HEADERS, tags: { endpoint: 'register' } }
        );
        trackServerStatus(regRes);
        registerDuration.add(regRes.timings.duration);

        const regBody = safeJson(regRes);
        const regOk = check(regRes, {
            'register: status is 201': r => r.status === 201,
            'register: returns user_id': () => regBody !== null && String(regBody.user_id || '').length > 0,
            'register: returns username': () => regBody !== null && regBody.username === username,
            'register: assigns analyst role': () => regBody !== null && regBody.role === 'analyst',
        });
        registerSuccessRate.add(regOk);

        if (!regOk) {
            sleep(0.2);
            return;
        }

        const loginRes = http.post(
            `${BASE_URL}/login`,
            JSON.stringify({ username, password }),
            { headers: JSON_HEADERS, tags: { endpoint: 'login' } }
        );
        trackServerStatus(loginRes);
        loginDuration.add(loginRes.timings.duration);

        const loginBody = safeJson(loginRes);
        const claims = loginBody && loginBody.token ? decodeJwtPayload(loginBody.token) : null;

        const loginOk = check(loginRes, {
            'post-register login: status is 200': r => r.status === 200,
            'post-register login: returns valid JWT': () => claims !== null,
            'post-register login: JWT user_id matches': () =>
                claims !== null && String(claims.user_id) === String(regBody.user_id),
            'post-register login: JWT username matches': () =>
                claims !== null && claims.username === username,
            'post-register login: JWT role is analyst': () =>
                claims !== null && claims.role === 'analyst',
            'post-register login: JWT exp > iat': () =>
                claims !== null && typeof claims.exp === 'number' && claims.exp > claims.iat,
        });
        loginSuccessRate.add(loginOk);
        if (loginOk) {
            tokensIssued.add(1);
        }
    });

    sleep(0.15);
}

// Scenario 2: Concurrent logins against the pre-seeded user pool
export function loginLoad(data) {
    const idx = (__VU * 31 + __ITER) % data.users.length;
    const user = data.users[idx];

    const res = http.post(
        `${BASE_URL}/login`,
        JSON.stringify({ username: user.username, password: user.password }),
        { headers: JSON_HEADERS, tags: { endpoint: 'login' } }
    );
    trackServerStatus(res);
    loginDuration.add(res.timings.duration);

    const body = safeJson(res);
    const claims = body && body.token ? decodeJwtPayload(body.token) : null;

    const ok = check(res, {
        'login: status is 200': r => r.status === 200,
        'login: token present and decodable': () => claims !== null,
        'login: username matches': () => body !== null && body.username === user.username,
        'login: role is analyst': () => claims !== null && claims.role === 'analyst',
    });
    loginSuccessRate.add(ok);
    if (ok) {
        tokensIssued.add(1);
    }

    sleep(0.1);
}

// Scenario 3: Duplicate registration, wrong password, unknown user, and malformed payload validation
export function negativeCases(data) {
    const existing = data.users[(__VU + __ITER) % data.users.length];

    group('negative_auth_checks', () => {
        // 1. Duplicate username -> 409 Conflict
        const dupRes = http.post(
            `${BASE_URL}/register`,
            JSON.stringify({ username: existing.username, password: 'AnotherValidPassword1!' }),
            {
                headers: JSON_HEADERS,
                tags: { endpoint: 'register_duplicate' },
                responseCallback: EXPECT_409,
            }
        );
        trackServerStatus(dupRes);
        duplicateDuration.add(dupRes.timings.duration);
        negativeChecksRate.add(check(dupRes, {
            'duplicate register returns 409': r => r.status === 409,
        }));

        // 2. Existing user + wrong password -> 401 Unauthorized
        const wrongPassRes = http.post(
            `${BASE_URL}/login`,
            JSON.stringify({ username: existing.username, password: 'DefinitelyWrongPassword!' }),
            {
                headers: JSON_HEADERS,
                tags: { endpoint: 'login_wrong_password' },
                responseCallback: EXPECT_401,
            }
        );
        trackServerStatus(wrongPassRes);
        badLoginDuration.add(wrongPassRes.timings.duration);
        negativeChecksRate.add(check(wrongPassRes, {
            'wrong password returns 401': r => r.status === 401,
        }));

        // 3. Unknown username -> 401 Unauthorized (no user enumeration)
        const unknownRes = http.post(
            `${BASE_URL}/login`,
            JSON.stringify({ username: `${data.runId}_ghost_${__VU}_${__ITER}`, password: 'SomePassword123!' }),
            {
                headers: JSON_HEADERS,
                tags: { endpoint: 'login_unknown_user' },
                responseCallback: EXPECT_401,
            }
        );
        trackServerStatus(unknownRes);
        negativeChecksRate.add(check(unknownRes, {
            'unknown user returns 401': r => r.status === 401,
        }));

        // 4. Whitespace-only username on /register -> 400 Bad Request
        const blankUserRes = http.post(
            `${BASE_URL}/register`,
            JSON.stringify({ username: '     ', password: 'ValidPassword123!' }),
            {
                headers: JSON_HEADERS,
                tags: { endpoint: 'register_blank_username' },
                responseCallback: EXPECT_400,
            }
        );
        trackServerStatus(blankUserRes);
        negativeChecksRate.add(check(blankUserRes, {
            'blank username returns 400': r => r.status === 400,
        }));

        // 5. Too-short password (<8 chars) on /register -> 400 Bad Request
        const shortPassRes = http.post(
            `${BASE_URL}/register`,
            JSON.stringify({ username: `${data.runId}_short_${__VU}_${__ITER}`, password: 'short' }),
            {
                headers: JSON_HEADERS,
                tags: { endpoint: 'register_short_password' },
                responseCallback: EXPECT_400,
            }
        );
        trackServerStatus(shortPassRes);
        negativeChecksRate.add(check(shortPassRes, {
            'short password returns 400': r => r.status === 400,
        }));

        // 6. Malformed JSON on /login -> 400 Bad Request
        const badJsonRes = http.post(
            `${BASE_URL}/login`,
            '{"username": "broken"',
            {
                headers: JSON_HEADERS,
                tags: { endpoint: 'login_malformed_json' },
                responseCallback: EXPECT_400,
            }
        );
        trackServerStatus(badJsonRes);
        negativeChecksRate.add(check(badJsonRes, {
            'malformed JSON returns 400': r => r.status === 400,
        }));
    });

    sleep(0.25);
}

// Scenario 4: Verify static UI pages and /health stay fast under auth load
export function uiAndHealthProbe() {
    const responses = http.batch([
        ['GET', `${BASE_URL}/health`, null, { tags: { endpoint: 'health' } }],
        ['GET', `${BASE_URL}/login`, null, { tags: { endpoint: 'ui_login' } }],
        ['GET', `${BASE_URL}/register`, null, { tags: { endpoint: 'ui_register' } }],
        ['GET', `${BASE_URL}/`, null, { tags: { endpoint: 'ui_index' } }],
    ]);

    for (const res of responses) {
        trackServerStatus(res);
    }

    check(responses[0], {
        'probe: GET /health is 200': r => r.status === 200,
    });
    check(responses[1], {
        'probe: GET /login serves HTML': r => r.status === 200 && r.body.includes('id="loginForm"'),
    });
    check(responses[2], {
        'probe: GET /register serves HTML': r => r.status === 200 && r.body.includes('id="registerForm"'),
    });
    check(responses[3], {
        'probe: GET / serves dashboard HTML': r => r.status === 200 && r.body.includes('Centinel'),
    });
}
