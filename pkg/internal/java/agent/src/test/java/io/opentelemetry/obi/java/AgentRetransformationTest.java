/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.obi.java;

import static java.util.Arrays.asList;
import static java.util.Collections.singletonList;
import static net.bytebuddy.matcher.ElementMatchers.any;
import static net.bytebuddy.matcher.ElementMatchers.is;
import static net.bytebuddy.matcher.ElementMatchers.isAbstract;
import static net.bytebuddy.matcher.ElementMatchers.named;
import static net.bytebuddy.matcher.ElementMatchers.not;
import static org.junit.jupiter.api.Assertions.*;

import io.opentelemetry.obi.java.ebpf.ThreadInfo;
import io.opentelemetry.obi.java.instrumentations.data.SSLStorage;
import java.io.InputStream;
import java.lang.instrument.Instrumentation;
import java.lang.instrument.UnmodifiableClassException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.SocketAddress;
import java.nio.channels.SocketChannel;
import java.util.*;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.ForkJoinTask;
import java.util.concurrent.FutureTask;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import net.bytebuddy.ByteBuddy;
import net.bytebuddy.agent.ByteBuddyAgent;
import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.agent.builder.AgentBuilder.RedefinitionStrategy;
import net.bytebuddy.agent.builder.ResettableClassFileTransformer;
import net.bytebuddy.asm.ModifierAdjustment;
import net.bytebuddy.description.modifier.MethodManifestation;
import net.bytebuddy.description.modifier.SyntheticState;
import net.bytebuddy.description.type.TypeDescription;
import net.bytebuddy.dynamic.ClassFileLocator;
import net.bytebuddy.dynamic.DynamicType;
import net.bytebuddy.dynamic.loading.ByteArrayClassLoader;
import net.bytebuddy.implementation.FixedValue;
import net.bytebuddy.implementation.StubMethod;
import net.bytebuddy.utility.JavaModule;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import testutil.AttachTasks.BaseResult;
import testutil.AttachTasks.ChainedPool;
import testutil.AttachTasks.Deferred;
import testutil.AttachTasks.Loaded;
import testutil.AttachTasks.Pool;
import testutil.AttachTasks.Result;
import testutil.AttachTasks.Task;
import testutil.LambdaFactory;

class AgentRetransformationTest extends AgentBuilder.Listener.Adapter {
  private static final int EXPECTED_BATCH_SIZE = 128;
  private static final int TEST_TID = 42;

  private final Instrumentation jvm = ByteBuddyAgent.install();
  private final List<List<Class<?>>> batches = new ArrayList<>();
  private final Map<ClassLoader, List<String>> transformed = new IdentityHashMap<>();
  private final Map<String, Throwable> errors = new HashMap<>();
  private ResettableClassFileTransformer transformer;
  private Supplier<Class<?>[]> snapshot;
  private int discoveries;
  private Class<?> unmodifiable;
  private Class<?> rejected;

  @AfterEach
  void removeTransformer() {
    if (transformer != null) {
      transformer.reset(
          jvm,
          RedefinitionStrategy.RETRANSFORMATION,
          new RedefinitionStrategy.DiscoveryStrategy.Explicit(snapshot.get()));
    }
  }

  @Test
  void selectsEachLoadedClassOnceAndTransformsFutureLoads() throws Exception {
    ClassLoader first = taskLoader();
    ClassLoader second = taskLoader();
    String task = Loaded.class.getName();
    String deferred = Deferred.class.getName();
    Class<?> a = first.loadClass(task);
    Class<?> b = second.loadClass(task);
    Class<?> ignored =
        new Runnable() {
          @Override
          public void run() {}
        }.getClass();
    unmodifiable = Loaded.class;
    install(
        Agent.builder(Collections.emptyMap()),
        a,
        b,
        ignored,
        unmodifiable,
        LambdaFactory.newRunnable().getClass(),
        LambdaFactory.newCallable("ok").getClass(),
        ThreadPoolExecutor.class,
        ForkJoinTask.class);

    assertTrue(errors.isEmpty(), errors::toString);
    assertEquals(
        singletonList(asList(a, b, ThreadPoolExecutor.class, ForkJoinTask.class)), batches);
    assertEquals(singletonList(task), transformed.get(first));
    assertEquals(singletonList(task), transformed.get(second));
    assertTrue(
        transformed
            .get(null)
            .containsAll(asList(ThreadPoolExecutor.class.getName(), ForkJoinTask.class.getName())));

    first.loadClass(deferred);
    assertEquals(asList(task, deferred), transformed.get(first));
  }

  @Test
  void recoversClassWhoseDefinitionStartedBeforeRegistration() throws Exception {
    CountDownLatch resolving = new CountDownLatch(1);
    CountDownLatch resume = new CountDownLatch(1);
    Map<String, byte[]> definitions = ClassFileLocator.ForClassLoader.readToNames(Loaded.class);
    ClassLoader racing =
        new ByteArrayClassLoader.ChildFirst(getClass().getClassLoader(), definitions) {
          @Override
          protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            if (name.equals(Task.class.getName())) {
              // Loaded has passed the load hook but cannot finish definition until its interface
              // resolves.
              resolving.countDown();
              assertTrue(assertDoesNotThrow(() -> resume.await(10, TimeUnit.SECONDS)));
            }
            return super.loadClass(name, resolve);
          }
        };
    ClassLoader normal =
        new ByteArrayClassLoader.ChildFirst(getClass().getClassLoader(), definitions);
    String task = Loaded.class.getName();
    FutureTask<Class<?>> loading =
        new FutureTask<>(
            () -> {
              Class<?> late = racing.loadClass(task);
              normal.loadClass(task);
              return late;
            });
    new Thread(loading).start();
    try {
      assertTrue(resolving.await(10, TimeUnit.SECONDS));
      install(
          Agent.builder(Collections.emptyMap()),
          () -> {
            Class<?>[] snapshot =
                Arrays.stream(jvm.getAllLoadedClasses())
                    .filter(
                        type -> type.getClassLoader() == racing || type.getClassLoader() == normal)
                    .toArray(Class<?>[]::new);
            resume.countDown();
            assertDoesNotThrow(() -> loading.get(10, TimeUnit.SECONDS));
            return snapshot;
          });

      assertTrue(errors.isEmpty(), errors::toString);
      assertEquals(2, discoveries);
      assertEquals(singletonList(singletonList(loading.get())), batches);
      assertEquals(singletonList(task), transformed.get(racing));
      assertEquals(singletonList(task), transformed.get(normal));
    } finally {
      resume.countDown();
    }
  }

  @Test
  void syntheticRunConsumesParentContext() throws Exception {
    checkGeneratedRun(MethodManifestation.PLAIN);
  }

  @Test
  void bridgeRunConsumesParentContext() throws Exception {
    checkGeneratedRun(MethodManifestation.BRIDGE);
  }

  private void checkGeneratedRun(MethodManifestation manifestation) throws Exception {
    Map<String, byte[]> definitions = testDefinitions();
    String name = Loaded.class.getName();
    definitions.put(
        name,
        new ByteBuddy()
            .redefine(Loaded.class)
            .visit(
                new ModifierAdjustment()
                    .withMethodModifiers(named("run"), SyntheticState.SYNTHETIC, manifestation))
            .make()
            .getBytes());
    ClassLoader loader =
        new ByteArrayClassLoader.ChildFirst(getClass().getClassLoader(), definitions);
    Class<?> type = loader.loadClass(name);
    Method run = type.getDeclaredMethod("run");
    assertTrue(run.isSynthetic());
    assertEquals(manifestation == MethodManifestation.BRIDGE, run.isBridge());
    Runnable task = (Runnable) type.getConstructor().newInstance();

    install(forLoader(loader), type);
    assertTrue(errors.isEmpty(), errors::toString);
    SSLStorage.trackTask(TEST_TID, task);
    try {
      task.run();
      assertNull(SSLStorage.parentThreadId(task));
    } finally {
      SSLStorage.untrackTask(task);
    }
  }

  @Test
  void instrumentsExecuteWhenLoaderCannotSeeFutureSuperclass() throws Exception {
    Map<String, byte[]> definitions = testDefinitions();
    definitions.put(Pool.class.getName(), ClassFileLocator.ForClassLoader.read(Pool.class));
    ClassLoader loader =
        new ByteArrayClassLoader.ChildFirst(getClass().getClassLoader(), definitions) {
          @Override
          public InputStream getResourceAsStream(String name) {
            return name.equals(BaseResult.class.getName().replace('.', '/') + ".class")
                ? null
                : super.getResourceAsStream(name);
          }

          @Override
          public Class<?> loadClass(String name) throws ClassNotFoundException {
            if (name.equals(BaseResult.class.getName())) {
              throw new ClassNotFoundException(name);
            }
            return super.loadClass(name);
          }
        };
    Class<?> type = loader.loadClass(Pool.class.getName());
    Executor pool = (Executor) type.getConstructor().newInstance();
    install(forLoader(loader), type);
    assertTrue(errors.isEmpty(), errors::toString);
    Runnable task = () -> {};
    try {
      pool.execute(task);
      assertEquals(TEST_TID, SSLStorage.parentThreadId(task));
    } finally {
      SSLStorage.untrackTask(task);
    }
  }

  // Supply a stable thread ID without requiring JNI in the test JVM.
  private Map<String, byte[]> testDefinitions() {
    Map<String, byte[]> definitions = new HashMap<>();
    definitions.put(
        ThreadInfo.class.getName(),
        new ByteBuddy()
            .redefine(ThreadInfo.class)
            .method(named("currentTid"))
            .intercept(FixedValue.value(TEST_TID))
            .make()
            .getBytes());
    return definitions;
  }

  @Test
  void matchingSocketChannelDoesNotLoadTaskFields() throws Exception {
    String name = "testutil.TaskChannel";
    Map<String, byte[]> definitions = ClassFileLocator.ForClassLoader.readToNames(Loaded.class);
    definitions.put(
        name,
        new ByteBuddy()
            .subclass(SocketChannel.class)
            .name(name)
            .defineField("localAddress", SocketAddress.class)
            .defineField("remoteAddress", SocketAddress.class)
            .defineField("task", Loaded.class)
            .method(isAbstract())
            .intercept(StubMethod.INSTANCE)
            .make()
            .getBytes());
    ClassLoader loader =
        new ByteArrayClassLoader.ChildFirst(getClass().getClassLoader(), definitions);
    Class<?> channel = loader.loadClass(name);
    assertArrayEquals(new Class<?>[] {channel}, loadedFixtures(loader));

    install(forLoader(loader), () -> loadedFixtures(loader));

    assertTrue(errors.isEmpty(), errors::toString);
    assertArrayEquals(new Class<?>[] {channel}, loadedFixtures(loader));
    loader.loadClass(Loaded.class.getName());
    assertEquals(asList(name, Loaded.class.getName()), transformed.get(loader));
  }

  @Test
  void transformsPreloadedFutureHierarchyOnlyOnce() throws Exception {
    ClassLoader loader = taskLoader();
    Class<?> result = loader.loadClass(Result.class.getName());
    Class<?> base = loader.loadClass(BaseResult.class.getName());
    Class<?> executor = loader.loadClass(Pool.class.getName());

    install(forLoader(loader), executor, result, base);

    assertTrue(errors.isEmpty(), errors::toString);
    assertEquals(singletonList(asList(executor, result, base)), batches);
    assertEquals(
        asList(executor.getName(), result.getName(), base.getName()), transformed.get(loader));
  }

  @Test
  void transformsLoaderPrivateFutureLoadedDuringExecutorRetransformation() throws Exception {
    ClassLoader loader = taskLoader();
    Class<?> executor = loader.loadClass(Pool.class.getName());
    assertArrayEquals(new Class<?>[] {executor}, loadedFixtures(loader));

    install(forLoader(loader), () -> loadedFixtures(loader));

    assertTrue(errors.isEmpty(), errors::toString);
    assertEquals(
        asList(executor.getName(), Result.class.getName(), BaseResult.class.getName()),
        transformed.get(loader));
    Class<?> result = loader.loadClass(Result.class.getName());
    assertEquals(asList(singletonList(executor), asList(result, result.getSuperclass())), batches);
    assertEquals(2, discoveries);
  }

  @Test
  void recoversNestedExecutorSignaturesOnce() throws Exception {
    ClassLoader loader = taskLoader();
    Class<?> executor = loader.loadClass(ChainedPool.class.getName());
    Class<?> base = loader.loadClass(BaseResult.class.getName());

    install(forLoader(loader), executor, base);

    assertTrue(errors.isEmpty(), errors::toString);
    assertEquals(
        asList(executor.getName(), base.getName(), Pool.class.getName(), Result.class.getName()),
        transformed.get(loader));
    assertEquals(
        asList(
            asList(executor, base),
            singletonList(loader.loadClass(Pool.class.getName())),
            singletonList(loader.loadClass(Result.class.getName()))),
        batches);
    assertEquals(2, discoveries);
  }

  @Test
  void splitsOnlyRejectedBatchesAndStopsAtSingleton() throws Exception {
    Class<?> a = taskLoader().loadClass(Loaded.class.getName());
    Class<?> b = taskLoader().loadClass(Loaded.class.getName());
    rejected = Loaded.class;
    Class<?> c = Deferred.class;
    install(Agent.builder(Collections.emptyMap()), a, b, rejected, c);
    assertEquals(
        asList(
            asList(a, b, rejected, c),
            asList(a, b),
            asList(rejected, c),
            singletonList(rejected),
            singletonList(c)),
        batches);
    assertTrue(errors.isEmpty(), errors::toString);
    for (Class<?> type : asList(a, b, c)) {
      assertEquals(singletonList(type.getName()), transformed.get(type.getClassLoader()));
    }
  }

  @Test
  void transformerErrorDoesNotRetryTheBatch() {
    IllegalStateException failure = new IllegalStateException("fixture");
    AgentBuilder builder =
        Agent.builder(Collections.emptyMap())
            .type(named(Loaded.class.getName()))
            .transform(
                (target, type, loader, module, domain) -> {
                  throw failure;
                });
    install(builder, Loaded.class, Deferred.class);
    assertEquals(singletonList(asList(Loaded.class, Deferred.class)), batches);
    assertEquals(Collections.singletonMap(Loaded.class.getName(), failure), errors);
    assertEquals(
        singletonList(Deferred.class.getName()), transformed.get(Loaded.class.getClassLoader()));
  }

  @Test
  void limitsBatchSize() throws Exception {
    Class<?>[] tasks = tasks(EXPECTED_BATCH_SIZE + 2);
    install(Agent.builder(Collections.emptyMap()), tasks);
    List<Class<?>> loaded = asList(tasks);
    assertEquals(
        asList(
            loaded.subList(0, EXPECTED_BATCH_SIZE),
            loaded.subList(EXPECTED_BATCH_SIZE, loaded.size())),
        batches);
    assertEquals(tasks.length, transformed.get(tasks[0].getClassLoader()).size());
  }

  @Test
  @EnabledIfEnvironmentVariable(named = "OBI_RUN_ATTACH_BENCHMARK", matches = "true")
  void benchmarkLoadedTasks() throws Exception {
    Class<?>[] tasks = tasks(6000);
    long start = System.nanoTime();
    install(Agent.builder(Collections.emptyMap()), tasks);
    assertTrue(errors.isEmpty(), errors::toString);
    System.out.printf(
        "Retransformed %d tasks in %d batches in %.3f s%n",
        tasks.length, batches.size(), (System.nanoTime() - start) / 1e9);
    assertEquals((tasks.length + EXPECTED_BATCH_SIZE - 1) / EXPECTED_BATCH_SIZE, batches.size());
    assertEquals(tasks.length, transformed.get(tasks[0].getClassLoader()).size());
  }

  // ChildFirst discards the class bytes after definition, as in an in-memory application loader.
  private ClassLoader taskLoader() {
    return new ByteArrayClassLoader.ChildFirst(
        getClass().getClassLoader(),
        ClassFileLocator.ForClassLoader.readToNames(
            Task.class,
            Loaded.class,
            Deferred.class,
            Pool.class,
            ChainedPool.class,
            Result.class,
            BaseResult.class));
  }

  private Class<?>[] loadedFixtures(ClassLoader loader) {
    return Arrays.stream(jvm.getInitiatedClasses(loader))
        .filter(type -> type.getClassLoader() == loader)
        .toArray(Class<?>[]::new);
  }

  // Keep bootstrap supertypes outside the fixture snapshot and its recovery batches.
  private AgentBuilder forLoader(ClassLoader loader) {
    return Agent.builder(Collections.emptyMap()).ignore(any(), not(is(loader)));
  }

  private Class<?>[] tasks(int count) throws ClassNotFoundException {
    ByteBuddy buddy = new ByteBuddy();
    Map<String, byte[]> definitions = new LinkedHashMap<>();
    for (int i = 0; i < count; i++) {
      String name = "testutil.Task" + i;
      definitions.put(
          name,
          buddy
              .subclass(Object.class)
              .name(name)
              .implement(i % 2 == 0 ? Runnable.class : Callable.class)
              .intercept(StubMethod.INSTANCE)
              .make()
              .getBytes());
    }
    ClassLoader loader = new ByteArrayClassLoader(getClass().getClassLoader(), definitions);
    Class<?>[] tasks = new Class<?>[count];
    int i = 0;
    for (String name : definitions.keySet()) {
      tasks[i++] = loader.loadClass(name);
    }
    return tasks;
  }

  // Bound discovery to the fixture snapshot but let the JVM apply the real transformer.
  private void install(AgentBuilder builder, Class<?>... snapshot) {
    install(builder, () -> snapshot);
  }

  private void install(AgentBuilder builder, Supplier<Class<?>[]> snapshot) {
    this.snapshot = snapshot;
    Instrumentation recording =
        (Instrumentation)
            Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class<?>[] {Instrumentation.class}, this::invoke);
    transformer = builder.with(this).installOn(recording);
  }

  private Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
    switch (method.getName()) {
      case "getAllLoadedClasses":
        discoveries++;
        return snapshot.get();
      case "isModifiableClass":
        if (args[0] == unmodifiable) {
          return false;
        }
        break;
      case "retransformClasses":
        List<Class<?>> batch = asList((Class<?>[]) args[0]);
        batches.add(batch);
        if (batch.contains(rejected)) {
          throw new UnmodifiableClassException();
        }
        break;
      default:
        break;
    }
    try {
      return method.invoke(jvm, args);
    } catch (InvocationTargetException e) {
      throw e.getCause();
    }
  }

  @Override
  public void onTransformation(
      TypeDescription type,
      ClassLoader loader,
      JavaModule module,
      boolean loaded,
      DynamicType dynamicType) {
    transformed.computeIfAbsent(loader, ignored -> new ArrayList<>()).add(type.getName());
  }

  @Override
  public void onError(
      String name, ClassLoader loader, JavaModule module, boolean loaded, Throwable error) {
    errors.put(name, error);
  }
}
