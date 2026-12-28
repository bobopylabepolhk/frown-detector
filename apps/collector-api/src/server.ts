import {
  ClickHouseTelemetryStore,
  InMemoryControlPlaneStore,
  InMemoryHotStateStore,
  InMemoryTelemetryStore,
  PgControlPlaneStore,
  RedisHotStateStore,
} from '@frown-detector/db';
import type {
  ControlPlaneStore,
  HotStateStore,
  TelemetryStore,
} from '@frown-detector/shared-types';
import { loadConfig } from './config.js';
import { createApp } from './app.js';

async function main(): Promise<void> {
  const config = loadConfig(process.env);

  let controlPlane: ControlPlaneStore;
  let hotState: HotStateStore;
  let telemetry: TelemetryStore;
  const closers: Array<() => Promise<void>> = [];

  if (config.databaseUrl) {
    const pgStore = new PgControlPlaneStore(config.databaseUrl);
    controlPlane = pgStore;
    closers.push(() => pgStore.close());
  } else if (config.allowInMemoryFallback) {
    controlPlane = new InMemoryControlPlaneStore();
  } else {
    throw new Error('DATABASE_URL is required in production');
  }

  if (config.redisUrl) {
    const redisStore = new RedisHotStateStore(config.redisUrl);
    hotState = redisStore;
    closers.push(() => redisStore.close());
  } else if (config.allowInMemoryFallback) {
    hotState = new InMemoryHotStateStore();
  } else {
    throw new Error('REDIS_URL is required in production');
  }

  if (config.clickhouseUrl) {
    telemetry = new ClickHouseTelemetryStore({
      baseUrl: config.clickhouseUrl,
      database: config.clickhouseDb,
      username: config.clickhouseUser,
      password: config.clickhousePassword,
    });
  } else if (config.allowInMemoryFallback) {
    telemetry = new InMemoryTelemetryStore();
  } else {
    throw new Error('CLICKHOUSE_URL is required in production');
  }

  const app = await createApp({
    config,
    controlPlane,
    hotState,
    telemetry,
  });

  const shutdown = async (signal: string) => {
    app.log.info({ signal }, 'shutting_down');
    await app.close();
    for (const close of closers) {
      await close().catch(() => {});
    }
    process.exit(0);
  };

  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));

  await app.listen({ host: config.host, port: config.port });
}

void main().catch((err) => {
  console.error('[collector-api] fatal startup error:', err instanceof Error ? err.message : err);
  process.exit(1);
});
