// Runs semantic-release with .releaserc.mjs: its engine,
// @semantic-release/core, and the plugins that the configuration names. The
// semantic-release package adds a command line to them, but also the plugin
// that publishes npm packages, and with it a whole npm, whose bundled
// dependencies bring advisories that nothing here can fix.
//
// Usage: node semantic-release.mjs [--dry-run], from the root of the
// repository. A run outside a CI is a dry run.
import semanticRelease, { getLogger, resolveConfig, resolveEnvCi } from "@semantic-release/core";

const args = process.argv.slice(2);
if (args.some((arg) => arg !== "--dry-run")) {
  console.error("usage: node semantic-release.mjs [--dry-run]");
  process.exit(2);
}

const { stdout, stderr, env } = process;
const cwd = process.cwd();
const envCi = resolveEnvCi({ env, cwd });
const context = { cwd, env, stdout, stderr, envCi, logger: getLogger({ stdout, stderr }) };

const dryRun = args.includes("--dry-run") || !envCi.isCi;
const { options, plugins } = await resolveConfig(context, { dryRun }, { buildPlugins: true });
context.options = options;

try {
  await semanticRelease({ context, plugins });
} catch {
  // The engine logged the error, without the secrets of the environment.
  process.exitCode = 1;
}
