import { DurableObject } from "cloudflare:workers";
import {
  REPORT_TTL_MS,
  type StoredReportInput,
  type StoredReportRow,
  clearReportsSql,
  handleWorkerFetch,
  initReportSchema,
  listReportsSql,
  recordReportsSql,
} from "./worker-routes.ts";

export type { StoredReportInput, StoredReportRow };

export class ReportCollector extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      initReportSchema(this.ctx.storage.sql);
    });
  }

  async recordReports(reports: StoredReportInput[]): Promise<void> {
    const now = Date.now();
    recordReportsSql(this.ctx.storage.sql, reports, now);
    await this.ctx.storage.setAlarm(now + REPORT_TTL_MS);
  }

  async listReports(): Promise<StoredReportRow[]> {
    return listReportsSql(this.ctx.storage.sql);
  }

  async clearReports(): Promise<void> {
    clearReportsSql(this.ctx.storage.sql);
    await this.ctx.storage.deleteAlarm();
  }

  async alarm(): Promise<void> {
    await this.ctx.storage.deleteAll();
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return handleWorkerFetch(request, env);
  },
} satisfies ExportedHandler<Env>;
