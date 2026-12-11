/**
 * Statement-level gates for an app's database client (see `db/types.ts` for the adapter contract).
 *
 * Every gated statement that comes to rest at the head of its connection is a choice point on the
 * `db` decision stream: tear picks which one is sent next, so the interleaving of two transactions'
 * statements is scheduled, recorded, shrunk and replayed exactly. Statements that don't need to
 * wait (the next one on a free connection) are sent straight away, and protocol housekeeping is
 * never a choice point.
 *
 * The gates are a `HostScheduler` alongside the app's runtime scheduler. They don't run the app's
 * tasks: the app submits statements, the gates send at most one per connection at a time and use
 * the adapter's `LockProbe` to notice a sent statement blocked on a lock, so tear can release
 * another connection instead of hanging. Ids and labels come from the connection a statement
 * belongs to, never from the order statements arrived in.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import type { HostScheduler, SchedulerSettle } from "../index.ts";
import type { Schedule, ScheduleLog } from "../protocol.ts";
import { StepScheduler, type StepSchedulerOptions } from "../schedule.ts";
import { raw, rawMacrotask } from "../system/raw.ts";
import type { ConnectionOptions, GatedConnection, LockProbe, LockSnapshot, StatementHandle, Submission } from "./types.ts";

/** Pseudo-connections (one per task name or gate name) number from here, clear of server connections. */
const PSEUDO_INDEX_BASE = 100_000;
const IDLE_QUIET_TURNS = 2;
const ACTIVE_QUIET_TURNS = 8;
const TEARDOWN_MESSAGE = "DbGates: the trial was torn down";
const ABORT_MESSAGE = "DbGates: the trial was aborted";
const CALL_TIMEOUT_ENV = "TEAR_CALL_TIMEOUT_MS";
/** Half of tear's 10 s default host call timeout. */
const DEFAULT_IO_DEADLINE_MS = 5_000;

export interface DbGatesOptions extends StepSchedulerOptions {
  /**
   * Real ms a released statement may stay in flight without the server reporting it waits on a
   * lock, before settle reports no-quiet. Default: half of tear's host call timeout
   * (`TEAR_CALL_TIMEOUT_MS`, 10 000 when unset, so 5 000), which becomes the 5 000 cap unless the
   * environment asks for a longer call timeout. A stuck statement is then named before the host
   * call times out.
   */
  readonly ioDeadlineMs?: number;
  /** When every in-flight statement waits on a lock and nothing else can run: "timeout" (default) ends one as a lock-wait timeout (tear chooses which), "fail" makes settle report no-quiet naming the blocked statements. */
  readonly onStuck?: "timeout" | "fail";
  /** Real ms between lock probes while statements are in flight (default 2). */
  readonly pollMs?: number;
  /**
   * Real ms the newest observed wait must age before a parked statement is released while two or
   * more statements wait (default 50). InnoDB publishes its CATS schedule weights asynchronously
   * within ~20 ms (spike S5); releasing sooner can grant a shared lock to a different waiter on
   * some runs, changing the grant order a replay expected.
   */
  readonly weightSettleMs?: number;
  /** Real ms a wait-for cycle may persist (the server is breaking a deadlock) before it counts as stuck (default 250; MySQL breaks a cycle in under 5 ms, spike S6). */
  readonly deadlockGraceMs?: number;
  /**
   * Optional real-ms quiet window when parked statements exist (default 0). Over a loopback TCP
   * wire proxy, a client that just received a reply may take a fraction of a millisecond to write
   * its next statement back across the socket; `waitActivityOr(quietSettleMs)` wakes immediately
   * when that statement arrives and only waits the full window when the connection is truly idle.
   */
  readonly quietSettleMs?: number;
}

/** One `takeEvents` entry: a statement or gate the gates released, saw waiting, or ended. */
export interface DbGateEvent {
  readonly name: "db.release" | "db.wait" | "db.done" | "db.timeout" | "db.gate";
  readonly data: { readonly label: string; readonly conn: string; readonly sql?: string; readonly error?: string };
}

type ItemState = "queued" | "parked" | "inflight" | "done" | "failed";

interface GatedItem {
  readonly kind: "statement" | "gate";
  readonly id: string;
  readonly label: string;
  readonly conn: ConnState;
  readonly gated: boolean;
  readonly sql?: string;
  state: ItemState;
  readonly submission?: Submission;
  resolveGate?: () => void;
  rejectGate?: (error: unknown) => void;
  /** The current lock probe says the server has this statement waiting. */
  waiting: boolean;
  /** The gates ended it as a lock-wait timeout; it waits for the server's error reply. */
  interrupted: boolean;
  timedOut: boolean;
  sentAt: number;
  /** When the probe first reported this statement waiting, or null when it is not waiting. */
  waitingSince: number | null;
}

interface ConnState {
  readonly name: string;
  /** 1-based in registration order for server connections; pseudo-connections start at PSEUDO_INDEX_BASE. */
  readonly index: number;
  readonly probe?: LockProbe;
  readonly serverId?: () => string | undefined;
  readonly queue: GatedItem[];
  inflight: GatedItem | null;
  /** Gated submissions seen on this connection, for the deterministic choice-point id. */
  seq: number;
  closed: boolean;
}

interface TrackedIo {
  readonly key: string;
  readonly since: number;
  done: boolean;
}

type Outcome =
  | { readonly kind: "idle" }
  | { readonly kind: "io"; readonly pendingIo: string[] }
  | { readonly kind: "teardown" };

type QuietResult = { readonly kind: "quiet" } | { readonly kind: "paused" } | Outcome;

const messageOf = (err: unknown): string => (err instanceof Error ? err.message : String(err));

/** The default-order id of the `seq`-th gated submission on connection `index`. */
function chooseId(index: number, seq: number): string {
  return String(index * 1_000_000 + seq);
}

/** The default order between two gated items: ascending id (connection, then sequence). */
function byDefaultId(a: GatedItem, b: GatedItem): number {
  const x = BigInt(a.id);
  const y = BigInt(b.id);
  return x < y ? -1 : x > y ? 1 : 0;
}

/**
 * Orders an app's database statements, one at a time per connection, following tear's schedule on
 * the `db` stream. Register each physical connection with `connection`; the adapter hands every
 * command it would send to `GatedConnection.submit`. Statements and `reached` gates that are
 * ready to run are choice points, released one per `StepScheduler.pick`.
 */
export class DbGates implements HostScheduler {
  readonly stream = "db" as const;
  private readonly steps: StepScheduler;
  private readonly ioDeadlineMs: number;
  private readonly onStuck: "timeout" | "fail";
  private readonly pollMs: number;
  private readonly weightSettleMs: number;
  private readonly deadlockGraceMs: number;
  private readonly quietSettleMs: number;
  private readonly taskContext = new AsyncLocalStorage<string>();
  private readonly stallListeners = new Set<(outcome: SchedulerSettle | null) => void>();
  private readonly conns: ConnState[] = [];
  private readonly tracks = new Set<TrackedIo>();
  private events: DbGateEvent[] = [];
  /** Completions and waits seen since the last decision, in the order the server happened to answer. */
  private unordered: Array<{ readonly index: number; readonly event: DbGateEvent }> = [];
  private realCount = 0;
  private pseudoCount = 0;
  private activity = 0;
  private activityWaiters: Array<() => void> = [];
  private readonly timerHandles = new Set<ReturnType<typeof raw.setTimeout>>();
  private driver: Promise<Outcome> | null = null;
  private generation = 0;
  /** Bumped whenever a sent statement completes: a probe result from before then is stale. */
  private completionGen = 0;
  /** The completion generation the last applied probe snapshot started at. */
  private polledCompletionGen = 0;
  /** Whether the host is driving this step right now: no choice point is taken outside its log. */
  private driving = true;
  /**
   * Whether a read-only hook (observe, choices, check) is running. Its statements are released in
   * default order without a choice point, so a hook that reads through the app's own gated pool
   * (every model's `observe` does) finishes instead of hanging behind the pause, and nothing it
   * sends enters the step's decisions.
   */
  private observing = false;
  private lastEdges: ReadonlyArray<readonly [string, string]> = [];
  private cycle = false;
  private cycleSince: number | null = null;
  private tornDown = false;
  private aborted = false;
  private stalled = false;
  private readonly abortListeners = new Set<() => void>();

  constructor(opts: DbGatesOptions = {}) {
    this.steps = new StepScheduler(opts);
    this.ioDeadlineMs = opts.ioDeadlineMs ?? defaultIoDeadlineMs(process.env);
    this.onStuck = opts.onStuck ?? "timeout";
    this.pollMs = opts.pollMs ?? 2;
    this.weightSettleMs = opts.weightSettleMs ?? 50;
    this.deadlockGraceMs = opts.deadlockGraceMs ?? 250;
    this.quietSettleMs = opts.quietSettleMs ?? 0;
  }

  /** Registers a physical connection; names it `c1`, `c2`, … in registration order. */
  connection(opts: ConnectionOptions): GatedConnection {
    if (this.tornDown) throw new Error(TEARDOWN_MESSAGE);
    const index = ++this.realCount;
    const conn: ConnState = {
      name: `c${index}`,
      index,
      probe: opts.probe,
      serverId: opts.serverId,
      queue: [],
      inflight: null,
      seq: 0,
      closed: false,
    };
    this.conns.push(conn);
    return {
      name: conn.name,
      submit: (submission) => this.submit(conn, submission),
      close: (error) => this.close(conn, error),
    };
  }

  /** An app-defined choice point, parked on the pseudo-connection for the current task (or its name). */
  reached(name: string): Promise<void> {
    if (this.tornDown) return Promise.reject(new Error(TEARDOWN_MESSAGE));
    if (this.aborted) return Promise.reject(new Error(ABORT_MESSAGE));
    const task = this.taskContext.getStore();
    const conn = this.pseudoConn(task === undefined ? `gate:${name}` : `task:${task}`);
    const seq = ++conn.seq;
    const item: GatedItem = {
      kind: "gate",
      id: chooseId(conn.index, seq),
      label: `gate:${name}`,
      conn,
      gated: true,
      state: "queued",
      waiting: false,
      interrupted: false,
      timedOut: false,
      sentAt: 0,
      waitingSince: null,
      resolveGate: undefined,
      rejectGate: undefined,
    };
    const promise = new Promise<void>((resolve, reject) => {
      item.resolveGate = resolve;
      item.rejectGate = reject;
    });
    conn.queue.push(item);
    this.bump();
    this.advance(conn);
    this.emit({ name: "db.gate", data: { label: item.label, conn: conn.name } });
    this.kick();
    return promise;
  }

  /** Runs `fn` with `name` as its task: statements and gates it reaches carry the name in their label. */
  task<T>(name: string, fn: () => T): T {
    return this.taskContext.run(name, fn);
  }

  /** Tracks I/O the gates must wait for before any choice point (a connection handshake). */
  track<T>(key: string, work: PromiseLike<T>): Promise<T> {
    const tracked: TrackedIo = { key, since: raw.dateNow(), done: false };
    this.tracks.add(tracked);
    this.bump();
    const promise = Promise.resolve(work);
    const finish = (): void => {
      if (tracked.done) return;
      tracked.done = true;
      this.tracks.delete(tracked);
      this.bump();
    };
    promise.then(finish, finish);
    return promise;
  }

  /**
   * Starts a step's state: connection ids number from 1 again and a previous step's wait edges
   * are forgotten. A step has several beginnings (its act, then its turn), and they share the
   * ids of every statement the step parked, so only this resets them.
   */
  beginStep(): void {
    for (const conn of this.conns) conn.seq = 0;
    this.lastEdges = [];
    this.cycle = false;
    this.cycleSince = null;
  }

  /** Starts one request of a step (an act, then a turn or settle) with tear's `db` schedule. */
  begin(schedule: Schedule | undefined, continuation = false): void {
    this.steps.begin(schedule, continuation);
  }

  /**
   * Holds every choice point until `resume`: the host calls this when a request that drives the
   * step has replied, so a statement the app starts in the gap before the next request stays
   * parked. A decision taken then would be logged nowhere (the next request begins its own log)
   * and the step's token could not replay it.
   */
  pause(): void {
    this.driving = false;
  }

  /** Resumes choice points for the request that is driving the step now. */
  resume(): void {
    if (this.tornDown || this.aborted) return;
    this.driving = true;
    this.bump();
    this.kick();
  }

  /**
   * Starts a read-only hook. A statement it sends through the app's gated pool is released in
   * default order, without a `pick` and without a log entry, so the hook can read the state it
   * observes; a hook that runs before any request (open) or on a paused step is never a decision.
   */
  beginObserve(): void {
    if (this.tornDown || this.aborted) return;
    this.observing = true;
    this.bump();
    this.kick();
  }

  /** Ends a read-only hook; choice points stay held until the next request resumes them. */
  endObserve(): void {
    if (!this.observing) return;
    this.observing = false;
    this.driving = false;
    this.bump();
  }

  /**
   * Ends the trial's pending work without waiting for it: every queued or parked submission
   * fails, and each listener (the proxy drops its connections) runs once. A host's `close` can
   * then finish instead of waiting on a statement that is blocked in the server. Unlike
   * `teardown`, this leaves the gates able to tear down normally afterwards.
   */
  abort(): void {
    if (this.tornDown || this.aborted) return;
    this.aborted = true;
    this.driving = false;
    const error = new Error(ABORT_MESSAGE);
    for (const conn of this.conns) {
      for (const item of conn.queue.splice(0)) {
        item.state = "failed";
        if (item.kind === "gate") item.rejectGate?.(error);
        else item.submission?.fail(error);
      }
    }
    for (const listener of [...this.abortListeners]) {
      try {
        listener();
      } catch {
        // A listener only drops connections; the trial is ending either way.
      }
    }
    this.bump();
  }

  /**
   * Registers what releasing the trial's connections takes (the proxy drops them), run by
   * `abort`. Returns a function that unregisters the listener; a listener added after an abort
   * runs at once.
   */
  onAbort(listener: () => void): () => void {
    this.abortListeners.add(listener);
    if (this.aborted) listener();
    return () => {
      this.abortListeners.delete(listener);
    };
  }

  /** The step's decisions so far. */
  log(): ScheduleLog {
    return this.steps.log();
  }

  /**
   * Reports a lock wait the server shows right now. The host calls this at the end of an act so
   * the act's reply carries every wait the step made: the driver's own poll can fall on either
   * side of the reply, and a replay would then report the same wait in a different reply.
   */
  async flush(): Promise<void> {
    if (this.tornDown) return;
    if (this.inflightStatements().length === 0) return;
    await this.poll(this.generation);
  }

  /** Settles the gates: releases what tear picks, then waits until nothing is runnable. */
  async settle(): Promise<SchedulerSettle> {
    if (this.tornDown || this.aborted) return teardownSettle();
    if (!this.driving && !this.observing) return this.pausedSettle();
    const gen = this.generation;
    for (;;) {
      if (this.generation !== gen) return teardownSettle();
      if (!this.driving && !this.observing) return this.pausedSettle();
      const out = await this.driverFor(gen);
      if (out.kind === "teardown") return teardownSettle();
      if (out.kind === "io") return { settled: false, reason: "io", pendingIo: out.pendingIo, nextTimerNs: null };
      if (this.parkedItems().length > 0 || this.inflightStatements().length > 0 || this.tracks.size > 0) continue;
      return { settled: true, reason: "idle", pendingIo: [], nextTimerNs: null };
    }
  }

  /** Settle outside a host drive: no choice point may be taken, so pending work is reported. */
  private pausedSettle(): SchedulerSettle {
    const pending = [
      ...this.parkedItems().map((item) => item.label),
      ...this.inflightStatements().map((item) => item.label),
      ...[...this.tracks].map((tracked) => tracked.key),
    ];
    if (pending.length > 0) return { settled: false, reason: "io", pendingIo: pending, nextTimerNs: null };
    return { settled: true, reason: "idle", pendingIo: [], nextTimerNs: null };
  }

  /**
   * Watches for an outcome that can never settle: a statement unanswered past its I/O deadline,
   * or every in-flight statement waiting on a lock with `onStuck: "fail"`. The listener is
   * called once with that I/O outcome; an idle driver is never reported, so an app that is
   * merely busy between statements is not mistaken for a stuck one. If the condition clears
   * before the host acts on it, the listener is called again with `null`, so a healthy act is
   * not failed later. Returns a function that stops watching. A local host subscribes while an
   * act is pending, so a stuck statement fails the step as `no-quiet` before the host call
   * timeout.
   */
  onStall(listener: (outcome: SchedulerSettle | null) => void): () => void {
    this.stallListeners.add(listener);
    return () => {
      this.stallListeners.delete(listener);
    };
  }

  /** The events since the last call. */
  takeEvents(): DbGateEvent[] {
    this.flushUnordered();
    const out = this.events;
    this.events = [];
    return out;
  }

  /** Stops the driver, fails every queued submission and pending gate, and releases the probes. */
  teardown(): void {
    const first = !this.tornDown;
    this.tornDown = true;
    this.generation++;
    const error = new Error(TEARDOWN_MESSAGE);
    const interrupted: Array<{ probe: LockProbe; serverId: string }> = [];
    const probes = new Set<LockProbe>();
    for (const conn of this.conns) {
      conn.closed = true;
      if (conn.probe) probes.add(conn.probe);
      const inflight = conn.inflight;
      if (inflight) {
        if (inflight.waiting && conn.probe && conn.serverId) {
          const serverId = conn.serverId();
          if (serverId !== undefined) interrupted.push({ probe: conn.probe, serverId });
        }
        inflight.state = "done";
        conn.inflight = null;
      }
      for (const item of conn.queue.splice(0)) {
        item.state = "failed";
        if (item.kind === "gate") item.rejectGate?.(error);
        else item.submission?.fail(error);
      }
    }
    this.tracks.clear();
    this.stallListeners.clear();
    this.abortListeners.clear();
    this.events = [];
    this.unordered = [];
    this.lastEdges = [];
    this.cycle = false;
    this.cycleSince = null;
    this.completionGen++;
    this.clearTimers();
    this.bump();
    if (first) {
      for (const { probe, serverId } of interrupted) probe.interrupt(serverId).catch(() => {});
      for (const probe of probes) probe.close();
    }
    this.conns.length = 0;
  }

  // --- connections -------------------------------------------------------------------------

  private submit(conn: ConnState, submission: Submission): StatementHandle {
    const gatedSeq = submission.gated ? conn.seq + 1 : 0;
    if (submission.gated) conn.seq = gatedSeq;
    const task = this.taskContext.getStore();
    const summary = submission.sql === undefined ? "command" : summarizeSql(submission.sql);
    const item: GatedItem = {
      kind: "statement",
      id: chooseId(conn.index, gatedSeq),
      label: `${task === undefined ? "" : `${task} `}${conn.name}: ${summary}`,
      conn,
      gated: submission.gated,
      sql: submission.sql,
      state: "queued",
      submission,
      waiting: false,
      interrupted: false,
      timedOut: false,
      sentAt: 0,
      waitingSince: null,
    };
    const handle: StatementHandle = {
      done: (error?: string) => this.complete(item, error),
      timedOut: () => item.timedOut,
    };
    if (conn.closed || this.tornDown || this.aborted) {
      item.state = "failed";
      submission.fail(new Error(this.aborted ? ABORT_MESSAGE : TEARDOWN_MESSAGE));
      return handle;
    }
    conn.queue.push(item);
    this.bump();
    this.advance(conn);
    this.kick();
    return handle;
  }

  private close(conn: ConnState, error: Error): void {
    conn.closed = true;
    for (const item of conn.queue.splice(0)) {
      item.state = "failed";
      if (item.kind === "gate") item.rejectGate?.(error);
      else item.submission?.fail(error);
    }
    this.bump();
  }

  /** Sends or parks the head of `conn` once its connection is free, in order. */
  private advance(conn: ConnState): void {
    while (conn.inflight === null && conn.queue.length > 0) {
      const head = conn.queue[0]!;
      if (head.gated) {
        if (head.state !== "parked") {
          head.state = "parked";
          this.bump();
        }
        return;
      }
      conn.queue.shift();
      this.sendItem(head);
      return;
    }
  }

  /** Sends a gated statement tear picked (or an ungated one that reached the head). */
  private sendItem(item: GatedItem): void {
    const conn = item.conn;
    item.state = "inflight";
    item.sentAt = raw.dateNow();
    conn.inflight = item;
    if (item.gated) this.emit({ name: "db.release", data: eventData(item) });
    try {
      item.submission!.send();
    } catch (err) {
      this.complete(item, messageOf(err));
    }
  }

  private complete(item: GatedItem, error?: string): void {
    if (item.state !== "inflight") return;
    item.state = "done";
    item.waiting = false;
    item.waitingSince = null;
    if (item.conn.inflight === item) item.conn.inflight = null;
    this.completionGen++;
    // A COMMIT, a ROLLBACK or a failed statement (a deadlock rolls the transaction back) can have
    // granted every lock: no earlier "waiting" observation holds, and a statement that waited most
    // of its deadline gets a fresh one to answer. Any other completion leaves the other
    // connections' waits as they are. Clearing them re-stamped a wait that was already old as new,
    // so every release paid weightSettleMs again while any statement waited: a long transaction
    // with two waiters ran at ~20 statements/s and crossed the host call timeout. It also reset
    // every in-flight statement's sentAt, which hid one that never answers from the I/O deadline.
    if (releasesLocks(item, error)) {
      const now = raw.dateNow();
      for (const conn of this.conns) {
        if (conn.inflight === null) continue;
        conn.inflight.waiting = false;
        conn.inflight.waitingSince = null;
        conn.inflight.sentAt = now;
      }
      this.lastEdges = [];
      this.cycle = false;
      this.cycleSince = null;
    }
    this.emit(
      {
        name: "db.done",
        data: error === undefined ? eventData(item) : { ...eventData(item), error },
      },
      item.conn,
    );
    this.bump();
    this.advance(item.conn);
    this.kick();
  }

  /** Releases a parked statement or gate (step 2 of the driver loop). */
  private release(item: GatedItem): void {
    const conn = item.conn;
    if (conn.queue[0] === item) conn.queue.shift();
    else conn.queue.splice(conn.queue.indexOf(item), 1);
    if (item.kind === "gate") {
      item.state = "done";
      this.emit({ name: "db.release", data: { label: item.label, conn: conn.name } });
      this.bump();
      item.resolveGate?.();
      this.advance(conn);
      return;
    }
    this.sendItem(item);
  }

  private pseudoConn(key: string): ConnState {
    for (const conn of this.conns) if (!conn.serverId && conn.name === key) return conn;
    const conn: ConnState = {
      name: key,
      index: PSEUDO_INDEX_BASE + ++this.pseudoCount,
      queue: [],
      inflight: null,
      seq: 0,
      closed: false,
    };
    this.conns.push(conn);
    return conn;
  }

  // --- the driver ---------------------------------------------------------------------------

  private kick(): void {
    void this.driverFor(this.generation);
  }

  private driverFor(gen: number): Promise<Outcome> {
    if (this.driver !== null) return this.driver;
    let promise!: Promise<Outcome>;
    promise = (async () => {
      let out: Outcome;
      try {
        out = await this.loop(gen);
      } catch (err) {
        out = { kind: "io", pendingIo: [messageOf(err)] };
      }
      if (this.driver === promise) this.driver = null;
      if (out.kind === "io") {
        this.stalled = true;
        const outcome: SchedulerSettle = { settled: false, reason: "io", pendingIo: out.pendingIo, nextTimerNs: null };
        for (const listener of [...this.stallListeners]) listener(outcome);
      } else if (this.stalled) {
        // The condition that would never settle is gone (the statement answered, the wait ended,
        // or the host stopped driving): a host that is waiting to fail the act can drop it.
        this.stalled = false;
        for (const listener of [...this.stallListeners]) listener(null);
      }
      return out;
    })();
    this.driver = promise;
    return promise;
  }

  private async loop(gen: number): Promise<Outcome> {
    if (this.tornDown) return { kind: "teardown" };
    for (;;) {
      if (this.generation !== gen) return { kind: "teardown" };
      if (!this.driving && !this.observing) return { kind: "idle" };
      const quiet = await this.waitQuiet(gen);
      if (quiet.kind === "paused") return { kind: "idle" };
      if (quiet.kind !== "quiet") return quiet;
      if (!this.driving && !this.observing) return { kind: "idle" };
      this.flushUnordered();
      if (this.observing) {
        // A read-only hook's statements are released in default order at once: no pick, no
        // change point and no decision, so nothing it sends can enter the step's token or
        // consume the schedule's randomness.
        const ready = this.parkedItems();
        if (ready.length > 0) {
          for (const item of [...ready].sort(byDefaultId)) this.release(item);
          continue;
        }
        const blocked = this.waitingStatements();
        if (blocked.length > 0) {
          // Never manufacture a timeout while only observing: a genuine wait is named when its
          // deadline passes, not rewritten to a 1205 the schedule did not choose.
          const now = raw.dateNow();
          const overdue = blocked.filter((item) => now - item.sentAt >= this.ioDeadlineMs);
          if (overdue.length > 0) {
            return { kind: "io", pendingIo: overdue.map((item) => this.waitDescription(item)) };
          }
          await this.waitActivityOr(this.pollMs);
          continue;
        }
      }
      // A completion may have released a lock another statement is marked waiting on. No pick or
      // stuck decision may rest on an observation from before it (see waitQuiet).
      if (
        this.inflightStatements().length > 0 &&
        this.waitingStatements().length > 0 &&
        this.completionGen !== this.polledCompletionGen
      ) {
        continue;
      }
      const parked = this.parkedItems();
      if (parked.length > 0) {
        const settle = this.weightSettleRemaining();
        if (settle > 0) {
          await this.waitActivityOr(settle);
          continue;
        }
        const chosen = this.steps.pick(parked.map((item) => ({ id: item.id, label: item.label })));
        const item = parked.find((candidate) => candidate.id === chosen.id)!;
        this.release(item);
        continue;
      }
      const waiting = this.waitingStatements();
      if (waiting.length > 0) {
        const out = await this.handleStuck(gen, waiting);
        if (out !== null) return out;
        continue;
      }
      if (this.inflightStatements().length > 0 || this.tracks.size > 0) continue;
      return { kind: "idle" };
    }
  }

  /**
   * Waits until every in-flight unit is done or a sent statement the server reports waiting, with
   * no wait-for cycle younger than the deadlock grace, and no activity for several raw macrotasks.
   * Polls the probes while statements are in flight.
   */
  private async waitQuiet(gen: number): Promise<QuietResult> {
    let seen = this.activity;
    let quiet = 0;
    let nextPoll = 0;
    for (;;) {
      if (this.generation !== gen) return { kind: "teardown" };
      if (!this.driving && !this.observing) return { kind: "paused" };
      const units = this.units();
      const statements = this.inflightStatements().length;
      const now = raw.dateNow();
      const overdue = units.filter((unit) => !unit.waiting && now - unit.since >= this.ioDeadlineMs);
      if (overdue.length > 0) return { kind: "io", pendingIo: overdue.map((unit) => unit.label) };
      // A completion since the last probe may have released a lock a statement is still marked
      // waiting on: an autocommit or multi-statement COMMIT, a DDL, `SET autocommit = 1`, a
      // RESET, a released user lock. Quiet, a release or a timeout must not rest on the old
      // observation, so probe again first. A still-waiting statement keeps its waitingSince
      // (poll only re-stamps a wait that has ended), and one that runs again gets a fresh
      // deadline. Skipping this poll let waitQuiet declare quiet with a waiter already running,
      // releasing a parked statement beside it or killing it with a false 1205.
      if (statements > 0 && this.waitingStatements().length > 0 && this.completionGen !== this.polledCompletionGen) {
        const out = await this.poll(gen);
        if (out.kind !== "ok") return out;
        nextPoll = raw.dateNow() + this.pollMs;
        continue;
      }
      if (statements > 0 && now >= nextPoll) {
        const out = await this.poll(gen);
        if (out.kind !== "ok") return out;
        nextPoll = raw.dateNow() + this.pollMs;
        continue;
      }
      if (units.some((unit) => !unit.waiting)) {
        await this.waitActivityOr(statements === 0 ? this.pollMs : Math.max(0, nextPoll - now));
        continue;
      }
      if (this.cycleBlocked()) {
        await this.waitActivityOr(Math.max(0, nextPoll - raw.dateNow()));
        continue;
      }
      await rawMacrotask();
      if (this.generation !== gen) return { kind: "teardown" };
      if (this.activity !== seen) {
        seen = this.activity;
        quiet = 0;
        continue;
      }
      quiet++;
      const threshold = units.length > 0 || this.parkedItems().length > 0 ? ACTIVE_QUIET_TURNS : IDLE_QUIET_TURNS;
      if (quiet >= threshold) {
        if (this.quietSettleMs > 0 && this.parkedItems().length > 0) {
          await this.waitActivityOr(this.quietSettleMs);
          if (this.generation !== gen) return { kind: "teardown" };
          if (this.activity !== seen) {
            seen = this.activity;
            quiet = 0;
            continue;
          }
        }
        return { kind: "quiet" };
      }
    }
  }

  private async poll(
    gen: number,
  ): Promise<{ readonly kind: "ok" } | { readonly kind: "io"; readonly pendingIo: string[] } | { readonly kind: "teardown" }> {
    const probes = new Set<LockProbe>();
    for (const conn of this.conns) if (conn.probe !== undefined && conn.inflight !== null) probes.add(conn.probe);
    if (probes.size === 0) return { kind: "ok" };
    const before = this.completionGen;
    let snapshots: LockSnapshot[];
    try {
      snapshots = await Promise.all([...probes].map((probe) => probe.snapshot()));
    } catch (err) {
      return { kind: "io", pendingIo: [messageOf(err)] };
    }
    if (this.generation !== gen) return { kind: "teardown" };
    if (this.completionGen !== before) return { kind: "ok" };
    // This snapshot started at completion `before`: a completion after it makes it stale.
    this.polledCompletionGen = before;
    const waiting = new Set<string>();
    const edges: Array<readonly [string, string]> = [];
    for (const snapshot of snapshots) {
      for (const serverId of snapshot.waiting) waiting.add(serverId);
      for (const edge of snapshot.edges) edges.push([edge[0], edge[1]]);
    }
    for (const conn of this.conns) {
      const item = conn.inflight;
      if (item === null) continue;
      const serverId = conn.serverId?.();
      const was = item.waiting;
      item.waiting = !item.interrupted && serverId !== undefined && waiting.has(serverId);
      if (item.waiting && !was) {
        item.waitingSince = raw.dateNow();
        this.emit({ name: "db.wait", data: eventData(item) }, conn);
      } else if (!item.waiting) {
        // A wait that ended (an autocommit statement or a DDL may have released its lock): the
        // statement runs again and gets a fresh I/O deadline from now.
        if (was) item.sentAt = raw.dateNow();
        item.waitingSince = null;
      }
    }
    this.lastEdges = edges;
    this.cycle = hasCycle(edges);
    if (!this.cycle) this.cycleSince = null;
    else if (this.cycleSince === null) this.cycleSince = raw.dateNow();
    return { kind: "ok" };
  }

  private cycleBlocked(): boolean {
    return this.cycle && this.cycleSince !== null && raw.dateNow() - this.cycleSince < this.deadlockGraceMs;
  }

  /**
   * How long the newest observed wait must still age before a release, while at least two statements
   * wait: the server publishes their CATS weights asynchronously (spike S5), and a release before
   * then can hand a queued lock to a different waiter on some runs.
   */
  private weightSettleRemaining(): number {
    if (this.weightSettleMs <= 0) return 0;
    const waiting = this.waitingStatements();
    if (waiting.length < 2) return 0;
    let newest = -Infinity;
    for (const item of waiting) newest = Math.max(newest, item.waitingSince ?? item.sentAt);
    const age = raw.dateNow() - newest;
    return age >= this.weightSettleMs ? 0 : this.weightSettleMs - age;
  }

  /** Step 3: every sent statement waits on a lock and nothing is runnable. */
  private async handleStuck(gen: number, waiting: readonly GatedItem[]): Promise<Outcome | null> {
    if (this.onStuck === "fail") {
      return { kind: "io", pendingIo: waiting.map((item) => this.waitDescription(item)) };
    }
    // Only a statement that can take a lock can be blocked on one. A plain SELECT (or SHOW or
    // other read) reported waiting is a probe false positive: killing it would manufacture a
    // 1205 lock timeout in an app that never waited on a row.
    const candidates = waiting.filter((item) => canWaitOnLock(item.sql));
    if (candidates.length === 0) {
      return { kind: "io", pendingIo: waiting.map((item) => `${item.label} is marked waiting but its statement takes no lock`) };
    }
    const chosen = this.steps.pick(candidates.map((item) => ({ id: item.id, label: `timeout ${item.label}` })));
    const victim = candidates.find((item) => item.id === chosen.id)!;
    const conn = victim.conn;
    victim.timedOut = true;
    victim.interrupted = true;
    victim.waiting = false;
    victim.waitingSince = null;
    victim.sentAt = raw.dateNow();
    this.cycle = false;
    this.cycleSince = null;
    this.lastEdges = [];
    this.emit({ name: "db.timeout", data: eventData(victim) });
    const serverId = conn.serverId?.();
    if (serverId === undefined || conn.probe === undefined) {
      return { kind: "io", pendingIo: [`${victim.label} has no server id to interrupt`] };
    }
    try {
      await conn.probe.interrupt(serverId);
    } catch (err) {
      return { kind: "io", pendingIo: [messageOf(err)] };
    }
    if (this.generation !== gen) return { kind: "teardown" };
    return null;
  }

  /** "c2: SELECT accounts FOR UPDATE waits on a lock held by c1", naming the holder where known. */
  private waitDescription(item: GatedItem): string {
    const serverId = item.conn.serverId?.();
    const holderId = serverId === undefined ? undefined : this.lastEdges.find(([waiter]) => waiter === serverId)?.[1];
    const holder = holderId === undefined ? undefined : this.conns.find((conn) => conn.serverId?.() === holderId);
    return `${item.label} waits on a lock${holder === undefined ? "" : ` held by ${holder.name}`}`;
  }

  // --- state helpers ------------------------------------------------------------------------

  private units(): Array<{ readonly label: string; readonly since: number; readonly waiting: boolean }> {
    const units: Array<{ label: string; since: number; waiting: boolean }> = [];
    for (const conn of this.conns) {
      const item = conn.inflight;
      if (item !== null) units.push({ label: item.label, since: item.sentAt, waiting: item.waiting && !item.interrupted });
    }
    for (const tracked of this.tracks) units.push({ label: tracked.key, since: tracked.since, waiting: false });
    return units;
  }

  private inflightStatements(): GatedItem[] {
    const items: GatedItem[] = [];
    for (const conn of this.conns) if (conn.inflight !== null) items.push(conn.inflight);
    return items;
  }

  private waitingStatements(): GatedItem[] {
    return this.inflightStatements().filter((item) => item.waiting && !item.interrupted);
  }

  private parkedItems(): GatedItem[] {
    const items: GatedItem[] = [];
    for (const conn of this.conns) for (const item of conn.queue) if (item.state === "parked") items.push(item);
    return items;
  }

  private bump(): void {
    this.activity++;
    const waiters = this.activityWaiters;
    this.activityWaiters = [];
    for (const wake of waiters) wake();
  }

  /** Waits `ms` real milliseconds on the raw timer, or until the next activity. */
  private waitActivityOr(ms: number): Promise<void> {
    return new Promise<void>((resolve) => {
      let settled = false;
      const finish = (): void => {
        if (settled) return;
        settled = true;
        this.timerHandles.delete(timer);
        raw.clearTimeout(timer);
        resolve();
      };
      const timer = raw.setTimeout(finish, ms);
      this.timerHandles.add(timer);
      this.activityWaiters.push(finish);
    });
  }

  private clearTimers(): void {
    const waiters = this.activityWaiters;
    this.activityWaiters = [];
    for (const timer of this.timerHandles) raw.clearTimeout(timer);
    this.timerHandles.clear();
    for (const wake of waiters) wake();
  }

  private emit(event: DbGateEvent, conn?: ConnState): void {
    if (conn === undefined) {
      // A connection-less event (a release, a timeout, a gate) is not part of the unordered
      // batch: flush what the connections already answered first, so `db.gate` and `db.release`
      // keep their place after the events the schedule put before them.
      this.flushUnordered();
      this.events.push(event);
    } else {
      this.unordered.push({ index: conn.index, event });
    }
  }

  /**
   * Moves the completions and waits seen since the last decision into the trace, by connection:
   * two connections' replies can reach the client in either order, but the set of them between
   * two decisions is fixed by the schedule, so the trace stays the same on replay.
   */
  private flushUnordered(): void {
    if (this.unordered.length === 0) return;
    const batch = this.unordered;
    this.unordered = [];
    batch.sort((a, b) => a.index - b.index);
    for (const { event } of batch) this.events.push(event);
  }
}

/** Makes a `DbGates`; sugar for `new DbGates(opts)`. */
export function dbGates(opts: DbGatesOptions = {}): DbGates {
  return new DbGates(opts);
}

/**
 * The default `ioDeadlineMs`: half the host call timeout tear is using, so a stuck statement
 * becomes a named no-quiet well before the host gives up on the call. An unset or invalid
 * `TEAR_CALL_TIMEOUT_MS` is tear's 10 s, giving the 5 s default; a longer one (the user asked for
 * more time) raises the bound with it.
 */
export function defaultIoDeadlineMs(env: Readonly<Record<string, string | undefined>>): number {
  const configured = env[CALL_TIMEOUT_ENV];
  if (configured === undefined) return DEFAULT_IO_DEADLINE_MS;
  const callTimeout = Number(configured);
  if (!Number.isFinite(callTimeout) || callTimeout <= 0) return DEFAULT_IO_DEADLINE_MS;
  return Math.max(1, Math.floor(callTimeout / 2));
}

/**
 * Whether a statement can be blocked on a lock another session holds. Only a statement that is
 * certainly a plain read is ruled out: every top-level statement is a SELECT, SHOW, DESCRIBE,
 * EXPLAIN, VALUES or TABLE (a CTE over a plain SELECT counts), with no FOR UPDATE, FOR SHARE or
 * LOCK IN SHARE MODE at any depth and no CTE wrapping DML. A plain read takes no row lock, so a
 * probe that reports one waiting is a false positive or a metadata-lock wait (behind
 * `LOCK TABLES ... WRITE` or a pending ALTER), which tear never turns into a 1205. Everything
 * else, including multi-statement COM_QUERY, CTEs over DML, CALL, FLUSH/OPTIMIZE/ANALYZE/XA/LOAD
 * and SQL this cannot parse, may be a real waiter.
 */
function canWaitOnLock(sql: string | undefined): boolean {
  if (sql === undefined) return false;
  const statements = splitStatements(tokenizeSql(sql));
  if (statements.length === 0) return true;
  return statements.some((tokens) => !isCertainlyPlainRead(tokens));
}

const PLAIN_READ_VERBS = new Set(["SELECT", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "VALUES", "TABLE"]);

const LOCKING_FUNCTIONS = new Set([
  "GET_LOCK",
  "PG_ADVISORY_LOCK",
  "PG_ADVISORY_LOCK_SHARED",
  "PG_ADVISORY_XACT_LOCK",
  "PG_ADVISORY_XACT_LOCK_SHARED",
]);

/** Whether one top-level statement is certainly a plain read that can never take a row lock. */
function isCertainlyPlainRead(input: readonly SqlToken[]): boolean {
  const tokens = stripOuterParens(input);
  if (tokens.length === 0) return false;
  if (hasLockingClause(tokens)) return false;
  if (tokens.some((token) => token.kind === "word" && LOCKING_FUNCTIONS.has(token.text.toUpperCase()))) return false;
  const verb = mainVerbIndex(tokens);
  if (verb < 0) return false;
  const keyword = tokens[verb]!.text.toUpperCase();
  if (!PLAIN_READ_VERBS.has(keyword)) return false;
  if (keyword === "EXPLAIN" || keyword === "DESCRIBE" || keyword === "DESC") {
    // EXPLAIN ANALYZE runs its statement; only ANALYZE of a plain read is still a plain read.
    const analyze = wordIndexAtDepth0(tokens, "ANALYZE", verb + 1);
    if (analyze < 0) return true;
    let start = analyze + 1;
    if (wordAt(tokens, start, "FORMAT")) start += punctAt(tokens, start + 1, "=") ? 3 : 2;
    const inner = mainVerbIndex(tokens.slice(start));
    return inner >= 0 && PLAIN_READ_VERBS.has(tokens[start + inner]!.text.toUpperCase());
  }
  return true;
}

function hasLockingClause(tokens: readonly SqlToken[]): boolean {
  return (
    hasWordsAtAnyDepth(tokens, ["FOR", "UPDATE"]) ||
    hasWordsAtAnyDepth(tokens, ["FOR", "NO", "KEY", "UPDATE"]) ||
    hasWordsAtAnyDepth(tokens, ["FOR", "SHARE"]) ||
    hasWordsAtAnyDepth(tokens, ["FOR", "KEY", "SHARE"]) ||
    hasWordsAtAnyDepth(tokens, ["LOCK", "IN", "SHARE", "MODE"])
  );
}

/** Splits a COM_QUERY into its top-level statements on `;`. */
function splitStatements(tokens: readonly SqlToken[]): SqlToken[][] {
  const statements: SqlToken[][] = [];
  let current: SqlToken[] = [];
  let depth = 0;
  for (const token of tokens) {
    if (token.kind === "punct" && token.text === "(") depth++;
    else if (token.kind === "punct" && token.text === ")") depth = Math.max(0, depth - 1);
    if (depth === 0 && token.kind === "punct" && token.text === ";") {
      if (current.length > 0) statements.push(current);
      current = [];
      continue;
    }
    current.push(token);
  }
  if (current.length > 0) statements.push(current);
  return statements;
}

/** Drops parentheses that wrap the whole statement: `(SELECT ...)` reads like `SELECT ...`. */
function stripOuterParens(tokens: readonly SqlToken[]): readonly SqlToken[] {
  let out = tokens;
  while (out.length >= 2 && punctAt(out, 0, "(")) {
    const close = skipParen(out, 0);
    if (close !== out.length - 1) break;
    out = out.slice(1, -1);
  }
  return out;
}

/** The index of the statement's main verb at depth 0, after any `WITH` CTE list. */
function mainVerbIndex(tokens: readonly SqlToken[]): number {
  if (!wordAt(tokens, 0, "WITH")) {
    for (let i = 0; i < tokens.length; i++) if (tokens[i]!.kind === "word") return i;
    return -1;
  }
  const afterCtes = skipCtes(tokens, 1);
  if (afterCtes < 0) return -1;
  for (let i = afterCtes; i < tokens.length; i++) if (tokens[i]!.kind === "word") return i;
  return -1;
}

/** The index after a `WITH [RECURSIVE] name [(cols)] AS (body) [, ...]` list, or -1. */
function skipCtes(tokens: readonly SqlToken[], start: number): number {
  let i = start;
  if (wordAt(tokens, i, "RECURSIVE")) i++;
  for (;;) {
    const name = tokens[i];
    if (name === undefined || (name.kind !== "word" && name.kind !== "quoted")) return -1;
    i++;
    if (punctAt(tokens, i, "(")) {
      const close = skipParen(tokens, i);
      if (close < 0) return -1;
      i = close + 1;
    }
    if (!wordAt(tokens, i, "AS")) return -1;
    i++;
    if (!punctAt(tokens, i, "(")) return -1;
    const close = skipParen(tokens, i);
    if (close < 0) return -1;
    i = close + 1;
    if (punctAt(tokens, i, ",")) {
      i++;
      continue;
    }
    return i;
  }
}

/** The index of the `)` matching the `(` at `open`, or -1. */
function skipParen(tokens: readonly SqlToken[], open: number): number {
  let depth = 0;
  for (let i = open; i < tokens.length; i++) {
    const token = tokens[i]!;
    if (token.kind === "punct" && token.text === "(") depth++;
    else if (token.kind === "punct" && token.text === ")") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function wordAt(tokens: readonly SqlToken[], index: number, word: string): boolean {
  const token = tokens[index];
  return token !== undefined && token.kind === "word" && token.text.toUpperCase() === word;
}

function punctAt(tokens: readonly SqlToken[], index: number, text: string): boolean {
  const token = tokens[index];
  return token !== undefined && token.kind === "punct" && token.text === text;
}

function wordIndexAtDepth0(tokens: readonly SqlToken[], word: string, start: number): number {
  let depth = 0;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i]!;
    if (token.kind === "punct" && token.text === "(") {
      depth++;
      continue;
    }
    if (token.kind === "punct" && token.text === ")") {
      depth = Math.max(0, depth - 1);
      continue;
    }
    if (i >= start && depth === 0 && token.kind === "word" && token.text.toUpperCase() === word) return i;
  }
  return -1;
}

/** Whether consecutive words appear at any depth (a locking clause inside a subquery counts). */
function hasWordsAtAnyDepth(tokens: readonly SqlToken[], words: readonly string[]): boolean {
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i]!.kind !== "word") continue;
    let matched = true;
    for (let j = 0; j < words.length; j++) {
      const next = tokens[i + j];
      if (next === undefined || next.kind !== "word" || next.text.toUpperCase() !== words[j]) {
        matched = false;
        break;
      }
    }
    if (matched) return true;
  }
  return false;
}

/** Whether a statement that just completed can have released locks another connection waits on. */
function releasesLocks(item: GatedItem, error: string | undefined): boolean {
  if (error !== undefined) return true;
  if (item.sql === undefined) return false;
  const summary = summarizeSql(item.sql);
  return summary === "COMMIT" || summary === "ROLLBACK";
}

function eventData(item: GatedItem): DbGateEvent["data"] {
  return item.sql === undefined
    ? { label: item.label, conn: item.conn.name }
    : { label: item.label, conn: item.conn.name, sql: item.sql };
}

function teardownSettle(): SchedulerSettle {
  return { settled: false, reason: "teardown", pendingIo: [], nextTimerNs: null };
}

/** Whether the wait-for edges contain a cycle (a deadlock the server is about to break). */
function hasCycle(edges: ReadonlyArray<readonly [string, string]>): boolean {
  const next = new Map<string, string[]>();
  for (const [waiter, holder] of edges) {
    const list = next.get(waiter);
    if (list === undefined) next.set(waiter, [holder]);
    else list.push(holder);
  }
  const visiting = new Set<string>();
  const done = new Set<string>();
  const visit = (node: string): boolean => {
    if (visiting.has(node)) return true;
    if (done.has(node)) return false;
    visiting.add(node);
    for (const holder of next.get(node) ?? []) if (visit(holder)) return true;
    visiting.delete(node);
    done.add(node);
    return false;
  };
  for (const node of next.keys()) if (visit(node)) return true;
  return false;
}

// --- SQL summaries --------------------------------------------------------------------------

export interface SqlToken {
  readonly kind: "word" | "quoted" | "string" | "punct";
  readonly text: string;
}

const WORD_CHAR = /[A-Za-z0-9_$]/;
const NOT_TABLE = new Set(["SELECT", "VALUES", "SET", "DEFAULT", "INTO", "FROM"]);

/**
 * A short, normalized description of a statement for its label: the leading keyword(s) and the
 * first table, with quoted identifiers unquoted and any schema prefix dropped. Literal values,
 * comments and column lists never appear.
 */
export function summarizeSql(sql: string): string {
  const tokens = tokenizeSql(sql);
  const first = tokens[0];
  if (first === undefined || first.kind !== "word") return "STATEMENT";
  const keyword = first.text.toUpperCase();
  switch (keyword) {
    case "SELECT": {
      const table = tableAfter(tokens, 0, ["FROM"]);
      let summary = table === null ? "SELECT" : `SELECT ${table}`;
      if (hasWords(tokens, ["FOR", "UPDATE"])) summary += " FOR UPDATE";
      else if (hasWords(tokens, ["FOR", "NO", "KEY", "UPDATE"])) summary += " FOR NO KEY UPDATE";
      else if (hasWords(tokens, ["FOR", "SHARE"])) summary += " FOR SHARE";
      else if (hasWords(tokens, ["FOR", "KEY", "SHARE"])) summary += " FOR KEY SHARE";
      else if (hasWords(tokens, ["LOCK", "IN", "SHARE", "MODE"])) summary += " LOCK IN SHARE MODE";
      return summary;
    }
    case "UPDATE":
      return withTable("UPDATE", tokens, 1, ["LOW_PRIORITY", "IGNORE", "ONLY"], []);
    case "INSERT":
    case "REPLACE":
      return withTable(keyword, tokens, 1, ["LOW_PRIORITY", "DELAYED", "HIGH_PRIORITY", "IGNORE"], ["INTO"]);
    case "DELETE":
      return withTable("DELETE", tokens, 1, ["LOW_PRIORITY", "QUICK", "IGNORE", "ONLY"], ["FROM"]);
    case "BEGIN":
      return "BEGIN";
    case "START":
      return tokens[1]?.kind === "word" && tokens[1].text.toUpperCase() === "TRANSACTION" ? "BEGIN" : "START";
    case "COMMIT":
    case "END":
      return "COMMIT";
    case "ROLLBACK":
    case "ABORT":
      return "ROLLBACK";
    case "SAVEPOINT":
      return "SAVEPOINT";
    case "SET":
      return "SET";
    default:
      return keyword;
  }
}

/**
 * Splits SQL into words, quoted identifiers, string values and punctuation; comments are dropped,
 * but the contents of MySQL's executable `/*!` comments are read as SQL, since the server runs them.
 */
export function tokenizeSql(sql: string): SqlToken[] {
  const tokens: SqlToken[] = [];
  let i = 0;
  while (i < sql.length) {
    const char = sql[i]!;
    if (/\s/.test(char)) {
      i++;
      continue;
    }
    // MySQL starts a `--` comment only when the second dash is followed by whitespace or a
    // control character (or the input ends): `a--1` is `a - (-1)`, not a comment.
    if (char === "-" && sql[i + 1] === "-" && (i + 2 >= sql.length || /[\s\x00-\x1f\x7f]/.test(sql[i + 2]!))) {
      i += 2;
      while (i < sql.length && sql[i] !== "\n") i++;
      continue;
    }
    if (char === "#") {
      while (i < sql.length && sql[i] !== "\n") i++;
      continue;
    }
    if (char === "/" && sql[i + 1] === "*") {
      if (sql[i + 2] === "!") {
        // MySQL executes the contents of `/*! ... */` and of a version-gated `/*!80000 ... */`
        // (8.4 runs every gate up to its own version), so a `FOR UPDATE` or `SET` inside one is
        // SQL, not a comment. Lex the contents in place; a gate newer than the server is still
        // read as SQL, which can only make the gates more conservative.
        i += 3;
        while (i < sql.length && sql[i]! >= "0" && sql[i]! <= "9") i++;
        const close = sql.indexOf("*/", i);
        tokens.push(...tokenizeSql(sql.slice(i, close < 0 ? sql.length : close)));
        i = close < 0 ? sql.length : close + 2;
        continue;
      }
      i += 2;
      while (i < sql.length && !(sql[i] === "*" && sql[i + 1] === "/")) i++;
      i = Math.min(sql.length, i + 2);
      continue;
    }
    if (char === "`" || char === '"') {
      const close = char;
      let text = "";
      i++;
      while (i < sql.length) {
        const inner = sql[i]!;
        if (inner === close) {
          if (sql[i + 1] === close) {
            text += close;
            i += 2;
            continue;
          }
          i++;
          break;
        }
        if (inner === "\\" && i + 1 < sql.length) {
          text += sql[i + 1];
          i += 2;
          continue;
        }
        text += inner;
        i++;
      }
      tokens.push({ kind: "quoted", text });
      continue;
    }
    if (char === "'") {
      i++;
      while (i < sql.length) {
        if (sql[i] === "\\") {
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          if (sql[i + 1] === "'") {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      tokens.push({ kind: "string", text: "" });
      continue;
    }
    if (char === "$") {
      // PostgreSQL dollar-quoted string literal (`$$...$$` or `$tag$...$tag$`).
      // A parameter placeholder like `$1` starts with a digit and is not a dollar quote.
      const match = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(i));
      if (match !== null) {
        const tag = match[0];
        const end = sql.indexOf(tag, i + tag.length);
        i = end < 0 ? sql.length : end + tag.length;
        tokens.push({ kind: "string", text: "" });
        continue;
      }
    }
    if (WORD_CHAR.test(char)) {
      let end = i;
      while (end < sql.length && WORD_CHAR.test(sql[end]!)) end++;
      tokens.push({ kind: "word", text: sql.slice(i, end) });
      i = end;
      continue;
    }
    tokens.push({ kind: "punct", text: char });
    i++;
  }
  return tokens;
}

/** The last identifier of the table after the first depth-0 occurrence of `keyword`. */
function tableAfter(tokens: readonly SqlToken[], start: number, keywords: readonly string[]): string | null {
  let depth = 0;
  for (let i = start; i < tokens.length; i++) {
    const token = tokens[i]!;
    if (token.kind === "punct" && token.text === "(") depth++;
    else if (token.kind === "punct" && token.text === ")") depth = Math.max(0, depth - 1);
    else if (depth === 0 && token.kind === "word" && token.text.toUpperCase() === keywords[0]) {
      const chain = identifierChain(tokens, i + 1);
      if (chain !== null) return chain;
    }
  }
  return null;
}

function withTable(
  prefix: string,
  tokens: readonly SqlToken[],
  start: number,
  modifiers: readonly string[],
  optional: readonly string[],
): string {
  let i = start;
  for (;;) {
    const token = tokens[i];
    if (token === undefined || token.kind !== "word") break;
    const upper = token.text.toUpperCase();
    if (modifiers.includes(upper) || optional.includes(upper)) {
      i++;
      continue;
    }
    break;
  }
  const table = identifierChain(tokens, i);
  return table === null ? prefix : `${prefix} ${table}`;
}

/** An identifier, dot-separated with any schema qualifier dropped (the last part is the table). */
function identifierChain(tokens: readonly SqlToken[], start: number): string | null {
  const first = tokens[start];
  if (first === undefined || (first.kind !== "word" && first.kind !== "quoted")) return null;
  if (first.kind === "word" && NOT_TABLE.has(first.text.toUpperCase())) return null;
  let name = first.text;
  let i = start + 1;
  while (tokens[i]?.kind === "punct" && tokens[i]!.text === ".") {
    const part = tokens[i + 1];
    if (part === undefined || (part.kind !== "word" && part.kind !== "quoted")) break;
    name = part.text;
    i += 2;
  }
  return name;
}

/** Whether the depth-0 tokens contain the given consecutive words. */
function hasWords(tokens: readonly SqlToken[], words: readonly string[]): boolean {
  let depth = 0;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i]!;
    if (token.kind === "punct" && token.text === "(") depth++;
    else if (token.kind === "punct" && token.text === ")") depth = Math.max(0, depth - 1);
    if (depth !== 0 || token.kind !== "word") continue;
    let matched = true;
    for (let j = 0; j < words.length; j++) {
      const next = tokens[i + j];
      if (next === undefined || next.kind !== "word" || next.text.toUpperCase() !== words[j]) {
        matched = false;
        break;
      }
    }
    if (matched) return true;
  }
  return false;
}
