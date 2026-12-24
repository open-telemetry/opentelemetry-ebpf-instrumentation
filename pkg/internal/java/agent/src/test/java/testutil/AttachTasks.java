/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package testutil;

import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.FutureTask;

public final class AttachTasks {
  private AttachTasks() {}

  public interface Task extends Runnable {}

  public static class Loaded implements Task {
    @Override
    public void run() {}

    // Reflecting on the declared methods would load this task during retransformation.
    public Deferred deferred() {
      return new Deferred();
    }
  }

  public static class BaseResult extends FutureTask<Object> {
    public BaseResult(Runnable task) {
      super(task, null);
    }

    @Override
    public void run() {
      super.run();
    }
  }

  public static class Result extends BaseResult {
    public Result(Runnable task) {
      super(task);
    }
  }

  public static class ChainedPool implements Executor {
    @Override
    public void execute(Runnable task) {
      task.run();
    }

    public Pool submit(Runnable task) {
      return null;
    }
  }

  public static class Pool extends CompletableFuture<Object> implements Executor {
    @Override
    public void execute(Runnable task) {
      task.run();
    }

    public Result submit(Runnable task) {
      return null;
    }
  }

  public static class Deferred implements Callable<Object> {
    @Override
    public Object call() {
      return this;
    }
  }
}
