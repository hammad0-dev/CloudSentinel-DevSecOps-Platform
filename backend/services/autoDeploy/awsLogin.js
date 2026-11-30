'use strict';
// AWS sign-in checks for the automatic flow (docs/auto-deploy.md, "AWS sign-in"). Before a shared-environment
// creation or destroy, a project deployment or a project destroy, `aws sts get-caller-identity` runs for every profile
// that step needs. An expired or missing sign-in fails fast with "sign in again: aws login --profile <name>" instead
// of Terraform's ExpiredToken text half-way through. The caller identity is never read, logged or returned: the
// command prints only the length of the ARN, and only the exit code and the error class are used.
const os = require('node:os');

const PROFILE = /^[A-Za-z0-9_-]{1,64}$/;
// Error text of the AWS CLI / SDK / Terraform provider for a sign-in that expired or never happened.
const EXPIRED = /ExpiredToken|token (has )?expired|session (has )?expired|expired.*(token|credential|login|session)|RequestExpired|InvalidClientTokenId|UnrecognizedClientException|Unable to locate credentials|could not be found|no valid credential|NoCredentialProviders|failed to refresh cached credentials|aws login|sso.*(expired|login)|login.*(expired|required)|The config profile .* could not be found/i;

const fail = (message, code) => Object.assign(new Error(message), { safe: true, status: 409, code });
const signInText = profiles => `AWS sign-in needed: sign in again with ${profiles.map(p => `aws login --profile ${p}`).join(' and ')}, then retry; nothing was changed`;

// A failure text that is an expired / missing sign-in, mapped to the friendly message (else null).
function loginProblem(text, profiles) {
  if (!EXPIRED.test(String(text || ''))) return null;
  const list = (Array.isArray(profiles) ? profiles : [profiles]).filter(p => PROFILE.test(p || ''));
  return list.length ? signInText(list) : 'AWS sign-in needed: sign in again with aws login, then retry; nothing was changed';
}

// run: (exe, args, opts) -> { code, stdout, stderr } (promoteStage.exec). Returns { check(profiles) }.
function awsLogin({ run = require('../promoteStage').exec, aws = process.env.AWS_CLI_BIN || 'aws', timeoutMs = 30000 } = {}) {
  const env = { PATH: `${os.homedir()}/.local/bin:/usr/local/bin:/usr/bin:/bin`, HOME: os.homedir(), AWS_PAGER: '', ...(process.env.AWS_CONFIG_FILE ? { AWS_CONFIG_FILE: process.env.AWS_CONFIG_FILE } : {}), ...(process.env.AWS_SHARED_CREDENTIALS_FILE ? { AWS_SHARED_CREDENTIALS_FILE: process.env.AWS_SHARED_CREDENTIALS_FILE } : {}) };
  return {
    // Resolves when every profile is signed in; rejects with code AWS_LOGIN_EXPIRED (sign in again) or
    // AWS_LOGIN_UNCHECKED (the check itself failed: network, CLI missing). Profiles are checked in order, all of them,
    // so the message names every profile that needs a sign-in.
    async check(profiles) {
      const list = [...new Set((profiles || []).filter(Boolean))];
      const bad = list.filter(p => !PROFILE.test(p));
      if (bad.length) throw fail('an AWS profile name is invalid; check SHARED_ENV_AWS_PROFILE, INFRA_AWS_PROFILE and PROMOTE_AWS_PROFILE', 'AWS_LOGIN_UNCHECKED');
      const expired = [], unchecked = [];
      for (const p of list) {
        const r = await run(aws, ['sts', 'get-caller-identity', '--profile', p, '--region', 'ap-south-1', '--query', 'length(Arn)', '--output', 'text'], { env, timeout: timeoutMs })
          .catch(() => ({ code: 1, stderr: 'could not run the AWS CLI' }));
        if (r.code === 0) continue;
        (EXPIRED.test(String(r.stderr || r.stdout || '')) ? expired : unchecked).push(p);
      }
      if (expired.length) throw fail(signInText(expired), 'AWS_LOGIN_EXPIRED');
      if (unchecked.length) throw fail(`could not check the AWS sign-in for ${unchecked.join(', ')} (network or AWS CLI problem); nothing was changed`, 'AWS_LOGIN_UNCHECKED');
      return { ok: true, profiles: list };
    },
  };
}

module.exports = { awsLogin, loginProblem, signInText, EXPIRED };
