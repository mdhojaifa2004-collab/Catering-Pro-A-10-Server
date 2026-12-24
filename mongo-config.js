const DEFAULT_DB_NAME = 'catering-pro';

/**
 * Resolve MongoDB connection settings from environment variables only.
 * Credentials must never be committed to source control.
 */
export function resolveMongoConfig(env = process.env) {
  const dbName = String(env.MONGODB_DB_NAME || DEFAULT_DB_NAME).trim() || DEFAULT_DB_NAME;
  const directUri = String(env.MONGODB_URI || '').trim();
  if (directUri) {
    return { uri: directUri, dbName };
  }

  const user = String(env.DB_USER || '').trim();
  const pass = String(env.DB_PASS || '').trim();
  const host = String(env.MONGODB_HOST || '').trim();
  if (!user || !pass || !host) {
    throw new Error(
      'MongoDB connection is not configured. Set MONGODB_URI or DB_USER, DB_PASS and MONGODB_HOST in the server environment.'
    );
  }

  return {
    uri: `mongodb+srv://${encodeURIComponent(user)}:${encodeURIComponent(pass)}@${host}/?retryWrites=true&w=majority`,
    dbName,
  };
}
