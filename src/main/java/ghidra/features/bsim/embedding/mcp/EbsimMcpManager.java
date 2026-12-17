package ghidra.features.bsim.embedding.mcp;

import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

import ghidra.framework.Application;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;

/**
 * Process-wide singleton owning the single embedded EBSim MCP server
 * instance. Callers register {@link EbsimMcpTool}s and call
 * {@link #ensureStarted()} to bring the server up (idempotently) once tools
 * are known, and {@link #shutdown()} to tear it down. Restarts triggered by
 * {@link #applyConfig(EbsimMcpConfig)} reuse the same tool registrations.
 */
public final class EbsimMcpManager {
	private static volatile EbsimMcpManager instance;

	private final Path settingsDir;
	private final Path portFile;
	private final String ebsimVersion;
	private final Map<String, EbsimMcpTool> tools = new LinkedHashMap<>();

	private EbsimMcpConfig cfg;
	private EbsimMcpServer server;
	private Thread shutdownHook;

	/**
	 * Dedicated lock guarding {@link #activeCounts} and {@link #activationOrder}
	 * below, kept separate from the manager's own monitor so that reads of the
	 * current program from Jetty worker threads never contend with, or get
	 * coupled to, {@code synchronized} start/stop/config methods.
	 */
	private final Object programLock = new Object();

	/**
	 * How many tool/windows in this process currently have each {@link Program}
	 * active. Ghidra tools are windows onto the same running instance, so the
	 * same program can be the "active program" of more than one tool/window at
	 * once; a program is only truly inactive once every window that had it
	 * active has moved on. An {@link IdentityHashMap} keys strictly on
	 * reference identity (never {@code Program.equals}/{@code hashCode}), which
	 * is the correct notion here: two distinct {@code Program} instances must
	 * never be conflated even if some future {@code equals} override treated
	 * them as logically equal.
	 */
	private final Map<Program, Integer> activeCounts = new IdentityHashMap<>();

	/**
	 * Programs with a positive {@link #activeCounts} entry, ordered from
	 * least- to most-recently-activated. The tail is the process-wide "current
	 * program" reported to MCP calls: the most recently activated program that
	 * is still active in at least one tool/window. Re-activating an
	 * already-active program moves it back to the tail. Entries are located
	 * and removed by reference identity ({@code ==}) via the iterator, never
	 * {@link Deque#remove(Object)}, since that would dispatch through
	 * {@code Program.equals}.
	 */
	private final Deque<Program> activationOrder = new ArrayDeque<>();

	private EbsimMcpManager(EbsimMcpConfig cfg, Path settingsDir, String ebsimVersion) {
		this.cfg = cfg;
		this.settingsDir = settingsDir;
		this.portFile = settingsDir.resolve("ebsim-mcp.json");
		this.ebsimVersion = ebsimVersion;
	}

	/**
	 * Returns the process-wide manager, resolving Ghidra's user settings
	 * directory and application version on first access. Must not be called
	 * from tests; use {@link #forTest(EbsimMcpConfig, Path)} instead.
	 */
	public static synchronized EbsimMcpManager getInstance() {
		if (instance == null) {
			Path dir = Application.getUserSettingsDirectory().toPath();
			String version = Application.getApplicationVersion();
			instance = new EbsimMcpManager(EbsimMcpConfig.defaults(), dir, version);
		}
		return instance;
	}

	/**
	 * Package-visible test seam: builds a manager against an injected config
	 * and settings directory, fully bypassing Ghidra's {@code Application}
	 * initialization so tests can run headless.
	 */
	static EbsimMcpManager forTest(EbsimMcpConfig cfg, Path settingsDir) {
		return new EbsimMcpManager(cfg, settingsDir, "test");
	}

	/**
	 * Registers a tool, keyed by {@link EbsimMcpTool#name()}. Registering
	 * another tool under a name that is already registered replaces the
	 * prior entry rather than appending, so repeated {@code init()} cycles
	 * (e.g. reopening a tool window) do not grow the tool list unbounded.
	 */
	public synchronized void registerTool(EbsimMcpTool t) {
		tools.put(t.name(), t);
	}

	/**
	 * Records that some tool/window has activated the given program, e.g. from
	 * {@code ProgramPlugin.programActivated(Program)}. Increments that
	 * program's reference count and marks it most-recently-activated. A
	 * {@code null} program is ignored: {@code ProgramPlugin} never reports a
	 * null activation, and there is nothing to count.
	 */
	public void programActivated(Program program) {
		if (program == null) {
			return;
		}
		synchronized (programLock) {
			activeCounts.merge(program, 1, Integer::sum);
			removeByIdentity(program);
			activationOrder.addLast(program);
		}
	}

	/**
	 * Records that some tool/window has deactivated the given program, e.g.
	 * from {@code ProgramPlugin.programDeactivated(Program)}. Decrements that
	 * program's reference count, removing it from tracking entirely once no
	 * tool/window has it active any longer. A {@code null} or untracked
	 * program is a no-op.
	 */
	public void programDeactivated(Program program) {
		if (program == null) {
			return;
		}
		synchronized (programLock) {
			Integer count = activeCounts.get(program);
			if (count == null) {
				return;
			}
			if (count <= 1) {
				activeCounts.remove(program);
				removeByIdentity(program);
			}
			else {
				activeCounts.put(program, count - 1);
			}
		}
	}

	/**
	 * Transition helper for a caller that must report at most one program
	 * active at a time (e.g. one {@code EmbeddingBSimPlugin} instance per
	 * Ghidra tool/window). Deactivates {@code previouslyReported} (if any) and
	 * activates {@code program} (if any), unless {@code program} is already
	 * {@code previouslyReported}, in which case this is a no-op. This keeps a
	 * caller that reports the same program more than once -- e.g. a startup
	 * seed and a framework {@code programActivated(Program)} callback both
	 * firing for the same already-open program -- from double-counting it in
	 * {@link #activeCounts}.
	 *
	 * @param previouslyReported the program this caller last reported active,
	 *            or {@code null} if none
	 * @param program the program this caller now has active, or {@code null}
	 *            if none
	 * @return {@code program}, to be stored by the caller as its new
	 *         previously-reported program
	 */
	public Program reportProgram(Program previouslyReported, Program program) {
		if (program == previouslyReported) {
			return previouslyReported;
		}
		if (previouslyReported != null) {
			programDeactivated(previouslyReported);
		}
		if (program != null) {
			programActivated(program);
		}
		return program;
	}

	/**
	 * Removes {@code program} from {@link #activationOrder} by reference
	 * identity, if present. Must be called with {@link #programLock} held.
	 */
	private void removeByIdentity(Program program) {
		Iterator<Program> it = activationOrder.iterator();
		while (it.hasNext()) {
			if (it.next() == program) {
				it.remove();
				return;
			}
		}
	}

	/**
	 * Returns the most-recently-activated {@link Program} that is still active
	 * in at least one tool/window, or {@code null} if none is active. Read by
	 * MCP tool-call handlers on Jetty worker threads.
	 */
	public Program getCurrentProgram() {
		synchronized (programLock) {
			return activationOrder.peekLast();
		}
	}

	/**
	 * Starts the server if enabled and not already running. No-op when
	 * disabled or already running.
	 */
	public synchronized void ensureStarted() {
		if (!cfg.enabled() || isRunning()) {
			return;
		}
		EbsimMcpBackend backend = new EbsimMcpBackend(cfg.readOnly());
		for (EbsimMcpTool tool : tools.values()) {
			backend.register(tool);
		}
		EbsimMcpServer newServer =
			new EbsimMcpServer(cfg, backend, portFile, ebsimVersion, this::getCurrentProgram);
		try {
			newServer.start();
		}
		catch (Exception e) {
			Msg.error(this, "Failed to start the EBSim MCP server", e);
			return;
		}
		server = newServer;
		installShutdownHook();
	}

	/**
	 * Stops the running server (if any), deletes the port file as part of
	 * that stop, and removes the JVM shutdown hook installed by
	 * {@link #ensureStarted()}.
	 */
	public synchronized void shutdown() {
		if (server != null) {
			server.stop();
			server = null;
		}
		removeShutdownHook();
	}

	/**
	 * Applies a new configuration, restarting the server only if it was
	 * running and the effective settings (host, port, enabled, readOnly)
	 * actually changed.
	 */
	public synchronized void applyConfig(EbsimMcpConfig newCfg) {
		boolean changed = !cfg.equals(newCfg);
		boolean wasRunning = isRunning();
		cfg = newCfg;
		if (changed && wasRunning) {
			shutdown();
			ensureStarted();
		}
	}

	public synchronized boolean isRunning() {
		return server != null;
	}

	/**
	 * Package-visible test seam: the number of distinct tools currently
	 * registered, after name-based deduplication.
	 */
	synchronized int registeredToolCount() {
		return tools.size();
	}

	public synchronized int currentPort() {
		return server == null ? -1 : server.boundPort();
	}

	private void installShutdownHook() {
		if (shutdownHook != null) {
			return;
		}
		shutdownHook = new Thread(this::shutdown, "ebsim-mcp-shutdown");
		Runtime.getRuntime().addShutdownHook(shutdownHook);
	}

	private void removeShutdownHook() {
		if (shutdownHook == null) {
			return;
		}
		Thread hook = shutdownHook;
		shutdownHook = null;
		try {
			Runtime.getRuntime().removeShutdownHook(hook);
		}
		catch (IllegalStateException e) {
			// the JVM is already shutting down and running this hook; nothing to remove
		}
	}
}
