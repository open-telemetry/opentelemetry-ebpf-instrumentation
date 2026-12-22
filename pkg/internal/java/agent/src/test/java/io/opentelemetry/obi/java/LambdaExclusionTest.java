/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.obi.java;

import static org.junit.jupiter.api.Assertions.*;

import java.lang.instrument.Instrumentation;
import java.util.Collections;
import java.util.concurrent.*;
import net.bytebuddy.agent.ByteBuddyAgent;
import net.bytebuddy.agent.builder.AgentBuilder.RedefinitionStrategy;
import net.bytebuddy.agent.builder.ResettableClassFileTransformer;
import org.junit.jupiter.api.Test;
import testutil.LambdaFactory;

/**
 * Verifies that dynamic agent attachment does not break lambda classes.
 *
 * <p>On Java 8, lambda classes are VM anonymous classes. Due to JDK-8145964, retransforming them
 * via {@code inst.retransformClasses()} corrupts their constant pool linkage to the host class,
 * causing NoClassDefFoundError. The bug was fixed in Java 9 (anonymous classes became
 * non-modifiable) and is irrelevant on Java 15+ (lambdas are hidden classes).
 */
class LambdaExclusionTest {
  @Test
  void lambdasWorkAfterAgentAttachment() throws Exception {
    // Lambdas come from testutil.LambdaFactory, outside io.opentelemetry.obi,
    // so they won't be ignored by the builder's nameStartsWith("io.opentelemetry.obi") rule.
    Callable<String> callable = LambdaFactory.newCallable("before");
    assertEquals("before", callable.call());

    Runnable runnable = LambdaFactory.newRunnable();
    runnable.run();

    ExecutorService executor = Executors.newSingleThreadExecutor();
    try {
      Future<String> f = executor.submit(LambdaFactory.newCallable("baseline"));
      assertEquals("baseline", f.get());
    } finally {
      shutdownAndAwait(executor);
    }

    Instrumentation inst = ByteBuddyAgent.install();
    ResettableClassFileTransformer transformer =
        Agent.builder(Collections.emptyMap()).installOn(inst);
    try {
      assertEquals("before", callable.call());
      runnable.run();
      executor = Executors.newSingleThreadExecutor();
      try {
        Future<String> f = executor.submit(LambdaFactory.newCallable("after-attach"));
        assertEquals("after-attach", f.get());

        executor.submit(LambdaFactory.newRunnable()).get();
      } finally {
        shutdownAndAwait(executor);
      }
    } finally {
      transformer.reset(inst, RedefinitionStrategy.RETRANSFORMATION);
    }
  }

  private static void shutdownAndAwait(ExecutorService executor) throws InterruptedException {
    executor.shutdown();
    if (!executor.awaitTermination(5, TimeUnit.SECONDS)) {
      executor.shutdownNow();
      fail("executor did not terminate within 5 seconds");
    }
  }
}
