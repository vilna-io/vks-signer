// Preserve URI credentials, TLS and query options when choosing a scratch database.
const [dsn, database, role] = process.argv.slice(2);
let url;
try {
  url = new URL(dsn);
} catch {
  process.stderr.write('expected a valid PostgreSQL URI\n');
  process.exit(1);
}
if (!['postgres:', 'postgresql:'].includes(url.protocol)) {
  throw new Error('expected PostgreSQL URI');
}
url.pathname = `/${database}`;
// libpq query options override path and userinfo; select the actual target too.
url.searchParams.delete('dbname');
if (role) {
  url.searchParams.delete('user');
  url.searchParams.delete('password');
  url.username = role;
  url.password = role; // public development fixture credentials only
}
process.stdout.write(url.toString());
