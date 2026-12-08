/**
 * AI destination names the control plane always publishes and always refuses to
 * route direct.
 *
 * `TONO_AI_SUFFIXES` is the floor of every signed policy's `ai_domains`: the
 * 25 first-party names Tono's lock covers. A bundle can add names; it can never
 * drop one of these (`POLICY_AI_FLOOR_MISSING`). Tono's hard-coded
 * `160.79.104.0/23` is not here: a prefix reaches the lock only when the
 * bundle's `ai_cidrs` carries it.
 *
 * `KERNEL_AI_*` mirror the kernel's built-in list (`segue-kernel/data/ai-lock.txt`
 * in segue-core, copied to the Swift test fixture). They are not published, since
 * the kernel already holds them; they are the second reference set for the
 * direct-rule refusal. A test compares them with that fixture.
 */
export const TONO_AI_SUFFIXES: readonly string[] = [
  'anthropic.com',
  'claude.ai',
  'claude.com',
  'claude.app',
  'claude.site',
  'clau.de',
  'anthropic.ai',
  'claudestudio.com',
  'claudemcpclient.com',
  'claudemcpcontent.com',
  'claudeusercontent.com',
  'chatgpt.com',
  'openai.com',
  'oaistatic.com',
  'oaiusercontent.com',
  'grok.com',
  'grok.x.com',
  'grokipedia.com',
  'x.ai',
  'perplexity.ai',
  'perplexity.com',
  'pplx.ai',
  'dashscope-intl.aliyuncs.com',
  'dashscope-us.aliyuncs.com',
  'maas.aliyuncs.com',
];

export const KERNEL_AI_SUFFIXES: readonly string[] = [
  'anthropic.com',
  'claude.ai',
  'claude.com',
  'claudeusercontent.com',
  'claudemcpcontent.com',
  'anthropic.ai',
  'claude.app',
  'claude.site',
  'clau.de',
  'claudestudio.com',
  'claudemcpclient.com',
  'openai.com',
  'chatgpt.com',
  'oaistatic.com',
  'oaiusercontent.com',
  'o33249.ingest.us.sentry.io',
  'cursor.sh',
  'cursor.com',
  'cursor-cdn.com',
  'cursorapi.com',
  'cursorvm.com',
  'anysphere-binaries.s3.us-east-1.amazonaws.com',
  'agent-stores.s3.us-east-1.amazonaws.com',
  'agent-stores.s3.amazonaws.com',
  'cursor.blob.core.windows.net',
  'accounts.spacex.ai',
  'spacexsi.com',
  'x.ai',
  'grok.com',
  'grokusercontent.com',
  'grokipedia.com',
  'grok.x.com',
  'perplexity.ai',
  'perplexity.com',
  'pplx.ai',
  'dashscope-intl.aliyuncs.com',
  'dashscope-us.aliyuncs.com',
  'maas.aliyuncs.com',
  'githubcopilot.com',
  'copilot-proxy.githubusercontent.com',
  'origin-tracker.githubusercontent.com',
  'copilot-telemetry.githubusercontent.com',
  'copilot-reports.github.com',
  'production-copilot-host.webpubsub.azure.com',
  'production-copilot-host-centralus.webpubsub.azure.com',
  'production-copilot-host-centralus-02.webpubsub.azure.com',
  'production-copilot-host-eastasia.webpubsub.azure.com',
  'production-copilot-host-austriaeast.webpubsub.azure.com',
  'production-copilot-host-westus.webpubsub.azure.com',
  'production-copilot-host-westus3.webpubsub.azure.com',
  'gemini.google.com',
  'aistudio.google.com',
  'codeassist.google.com',
  'generativelanguage.googleapis.com',
  'cloudcode-pa.googleapis.com',
];

export const KERNEL_AI_CIDRS: readonly string[] = [
  '160.79.104.0/23',
  '153.61.224.0/22',
  '2607:6bc0::/48',
];
