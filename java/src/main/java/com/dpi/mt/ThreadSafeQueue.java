package com.dpi.mt;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Bounded, blocking, thread-safe queue used for Reader → LB → FP → Output hand-off.
 * Faithful port of the C++ {@code ThreadSafeQueue} / {@code TSQueue} templates
 * (mutex + two condition variables + shutdown flag).
 *
 * @param <T> element type
 */
public class ThreadSafeQueue<T> {
    private final Deque<T> queue = new ArrayDeque<>();
    private final ReentrantLock lock = new ReentrantLock();
    private final Condition notEmpty = lock.newCondition();
    private final Condition notFull = lock.newCondition();
    private final int maxSize;
    private boolean shutdown = false;

    public ThreadSafeQueue() {
        this(10000);
    }

    public ThreadSafeQueue(int maxSize) {
        this.maxSize = maxSize;
    }

    /** Push an item, blocking while the queue is full (no-op after shutdown). */
    public void push(T item) {
        lock.lock();
        try {
            while (queue.size() >= maxSize && !shutdown) {
                notFull.awaitUninterruptibly();
            }
            if (shutdown) {
                return;
            }
            queue.addLast(item);
            notEmpty.signal();
        } finally {
            lock.unlock();
        }
    }

    /** Try to push without blocking; returns false if full or shut down. */
    public boolean tryPush(T item) {
        lock.lock();
        try {
            if (queue.size() >= maxSize || shutdown) {
                return false;
            }
            queue.addLast(item);
            notEmpty.signal();
            return true;
        } finally {
            lock.unlock();
        }
    }

    /** Pop an item, blocking until one is available or the queue is shut down. */
    public Optional<T> pop() {
        lock.lock();
        try {
            while (queue.isEmpty() && !shutdown) {
                notEmpty.awaitUninterruptibly();
            }
            if (queue.isEmpty()) {
                return Optional.empty();
            }
            T item = queue.pollFirst();
            notFull.signal();
            return Optional.of(item);
        } finally {
            lock.unlock();
        }
    }

    /** Pop with a timeout; empty on timeout or shutdown. Mirrors C++ {@code popWithTimeout}. */
    public Optional<T> popWithTimeout(long timeoutMillis) {
        lock.lock();
        try {
            long remaining = TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
            while (queue.isEmpty() && !shutdown) {
                if (remaining <= 0) {
                    return Optional.empty();
                }
                remaining = notEmpty.awaitNanos(remaining);
            }
            if (queue.isEmpty()) {
                return Optional.empty();
            }
            T item = queue.pollFirst();
            notFull.signal();
            return Optional.of(item);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        } finally {
            lock.unlock();
        }
    }

    public boolean isEmpty() {
        lock.lock();
        try {
            return queue.isEmpty();
        } finally {
            lock.unlock();
        }
    }

    public int size() {
        lock.lock();
        try {
            return queue.size();
        } finally {
            lock.unlock();
        }
    }

    /** Signal shutdown and wake all waiting threads. */
    public void shutdown() {
        lock.lock();
        try {
            shutdown = true;
            notEmpty.signalAll();
            notFull.signalAll();
        } finally {
            lock.unlock();
        }
    }

    public boolean isShutdown() {
        lock.lock();
        try {
            return shutdown;
        } finally {
            lock.unlock();
        }
    }
}
