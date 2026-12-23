package ghidra.features.bsim.embedding.naming;

import java.lang.reflect.Method;
import java.util.Objects;

import ghidra.framework.data.DomainObjectAdapterDB;
import ghidra.framework.model.AbortedTransactionListener;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.WrappingTaskMonitor;
import utility.function.ExceptionalFunction;
import utility.function.ExceptionalSupplier;

final class StoredMatchTransactions {
	private StoredMatchTransactions() {}

	static <T> T headless(Program program, String description,
			ExceptionalSupplier<T, CancelledException> action) throws CancelledException {
		var database = database(program);
		Method readManager = access(DomainObjectAdapterDB.class, "getTransactionManager");
		Object manager = invoke(readManager, database);
		synchronized (manager) {
			requireAvailable(program, database, readManager, manager);
			return finish(program, program.startTransaction(description), action);
		}
	}

	static <T> T interactive(Program program, String description, TaskMonitor monitor,
			ExceptionalFunction<TaskMonitor, T, CancelledException> action) throws CancelledException {
		var database = database(program);
		Method readManager = access(DomainObjectAdapterDB.class, "getTransactionManager");
		Method reserve = access(DomainObjectAdapterDB.class, "lockForSnapshot", boolean.class,
			String.class);
		Method release = access(reserve.getReturnType(), "releaseLock");
		Method begin = access(readManager.getReturnType(), "startTransaction",
			DomainObjectAdapterDB.class, String.class, AbortedTransactionListener.class,
			boolean.class, boolean.class);
		Object manager = invoke(readManager, database);
		TaskMonitor reservation = null;
		try {
			int transaction;
			synchronized (manager) {
				requireAvailable(program, database, readManager, manager);
				// The native snapshot lock makes competing transaction starts wait via
				// Ghidra's task dialog, while transaction queries on the EDT remain available.
				reservation = (TaskMonitor) invoke(reserve, database, true, description);
				if (reservation == null) {
					throw new IllegalStateException("Unable to reserve a Ghidra write task.");
				}
				// Only this transaction bypasses the reservation. Keep it held until commit
				// so a competing start cannot join the owning transaction.
				transaction = (Integer) invoke(begin, manager, database, description, null, true, true);
			}
			var activeMonitor = withReservationCancellation(monitor, reservation);
			return finish(program, transaction, () -> {
				activeMonitor.checkCancelled();
				T result = action.apply(activeMonitor);
				activeMonitor.checkCancelled();
				return result;
			});
		}
		finally {
			if (reservation != null) {
				invoke(release, reservation);
			}
		}
	}

	private static TaskMonitor withReservationCancellation(TaskMonitor monitor, TaskMonitor reservation) {
		return new WrappingTaskMonitor(monitor) {
			@Override
			public boolean isCancelled() {
				return super.isCancelled() || reservation.isCancelled();
			}

			@Override
			public void checkCancelled() throws CancelledException {
				super.checkCancelled();
				reservation.checkCancelled();
			}
		};
	}

	private static void requireAvailable(Program program, DomainObjectAdapterDB database,
			Method readManager, Object manager) {
		if (invoke(readManager, database) != manager || program.getCurrentTransactionInfo() != null ||
			program.isLocked()) {
			throw new IllegalStateException("The program is busy. Try again after its current work finishes.");
		}
		if (!program.isChangeable()) {
			throw new IllegalStateException("The program is read-only.");
		}
	}

	private static <T> T finish(Program program, int transaction,
			ExceptionalSupplier<T, CancelledException> action) throws CancelledException {
		T result;
		boolean commit = false;
		boolean committed;
		try {
			result = action.get();
			commit = true;
		}
		finally {
			committed = program.endTransaction(transaction, commit);
		}
		if (!committed) {
			throw new IllegalStateException("The stored match transaction did not commit.");
		}
		return result;
	}

	private static DomainObjectAdapterDB database(Program program) {
		if (program instanceof DomainObjectAdapterDB database) {
			return database;
		}
		throw new IllegalStateException("Stored match writes require a Ghidra database program.");
	}

	private static Method access(Class<?> type, String name, Class<?>... parameters) {
		try {
			var method = type.getDeclaredMethod(name, parameters);
			method.setAccessible(true);
			return method;
		}
		catch (ReflectiveOperationException | RuntimeException e) {
			throw new IllegalStateException("Ghidra does not expose the required transaction support.", e);
		}
	}

	private static Object invoke(Method method, Object receiver, Object... arguments) {
		try {
			return method.invoke(Objects.requireNonNull(receiver), arguments);
		}
		catch (ReflectiveOperationException e) {
			throw new IllegalStateException("Unable to reserve or release the Ghidra write task.", e);
		}
	}
}
