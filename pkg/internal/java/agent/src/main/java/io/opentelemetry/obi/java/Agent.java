/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.obi.java;

import static net.bytebuddy.dynamic.loading.ClassInjector.UsingInstrumentation.Target.BOOTSTRAP;
import static net.bytebuddy.matcher.ElementMatchers.isDefaultFinalizer;
import static net.bytebuddy.matcher.ElementMatchers.isVirtual;
import static net.bytebuddy.matcher.ElementMatchers.nameStartsWith;

import io.opentelemetry.obi.java.ebpf.*;
import io.opentelemetry.obi.java.instrumentations.*;
import io.opentelemetry.obi.java.instrumentations.data.BytesWithLen;
import io.opentelemetry.obi.java.instrumentations.data.Connection;
import io.opentelemetry.obi.java.instrumentations.data.JdkHttpClientPropagation;
import io.opentelemetry.obi.java.instrumentations.data.JdkHttpClientTask;
import io.opentelemetry.obi.java.instrumentations.data.SSLStorage;
import io.opentelemetry.obi.java.instrumentations.util.ByteBufferExtractor;
import io.opentelemetry.obi.java.instrumentations.util.CappedConcurrentHashMap;
import io.opentelemetry.obi.java.instrumentations.util.NettyChannelExtractor;
import java.io.File;
import java.io.InputStream;
import java.lang.instrument.Instrumentation;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.util.*;
import java.util.concurrent.TimeUnit;
import net.bytebuddy.agent.ByteBuddyAgent;
import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.agent.builder.AgentBuilder.RedefinitionStrategy;
import net.bytebuddy.description.type.TypeDefinition;
import net.bytebuddy.description.type.TypeDescription;
import net.bytebuddy.dynamic.ClassFileLocator;
import net.bytebuddy.dynamic.loading.ClassInjector;
import net.bytebuddy.dynamic.scaffold.MethodGraph;
import net.bytebuddy.pool.TypePool;
import net.bytebuddy.utility.JavaModule;

public class Agent {
  private static final int RETRANSFORMATION_BATCH_SIZE = 128;

  public static int IOCTL_CMD = 0x0b10b1;

  public static volatile boolean debugOn = false;
  private static volatile boolean agentLoaded = false;

  public static class NativeLib {
    // Used to send data to the eBPF side, both TLS traffic and thread Parent Context
    public static native int ioctl(int fd, int cmd, long argp);

    public static native int sendThreadContext(int cmd, byte operation, long parentId);

    // Used to find the OS thread id for thread correlation.
    public static native int gettid();
  }

  static AgentBuilder builder(Map<String, String> opts) {
    Retransformation retransformation = new Retransformation();
    MethodGraph.Compiler declaredMethods = new DeclaredMethods();
    AgentBuilder builder =
        new AgentBuilder.Default()
            .with(
                new AgentBuilder.LocationStrategy() {
                  @Override
                  public ClassFileLocator classFileLocator(
                      ClassLoader classLoader, JavaModule module) {
                    return ClassFileLocator.ForClassLoader.of(classLoader);
                  }
                })
            .disableClassFormatChanges()
            .ignore(nameStartsWith("io.opentelemetry.obi"))
            // Link hierarchy matchers before registration to avoid racing application class
            // loading on the first match (see #4244).
            .warmUp(Object.class)
            .with(RedefinitionStrategy.RETRANSFORMATION)
            .with(
                RedefinitionStrategy.BatchAllocator.ForFixedSize.ofSize(
                    RETRANSFORMATION_BATCH_SIZE))
            .with(retransformation::discover)
            .with(RedefinitionStrategy.Listener.BatchReallocator.splitting())
            .with(retransformation)
            .with(AgentBuilder.InitializationStrategy.NoOp.INSTANCE)
            .with(
                (type, byteBuddy, locator, methodNameTransformer, loader, module, domain) -> {
                  if (!(type instanceof TypeDescription.ForLoadedType)) {
                    retransformation.recordLoad(loader, type.getName());
                    return byteBuddy.redefine(type, locator);
                  }

                  // Advice only changes declared method bodies. Decoration also preserves
                  // the original class modifiers, including those of anonymous classes.
                  return byteBuddy
                      .with(declaredMethods)
                      .ignore(isDefaultFinalizer())
                      .decorate(
                          retransformationType(type, locator, loader, retransformation), locator);
                });
    if (optEnabled(opts, "debugBB")) {
      builder = builder.with(AgentBuilder.Listener.StreamWriting.toSystemOut());
    }

    return builder
        .type(ClassLoaderInst.type())
        .transform(ClassLoaderInst.transformer())
        .type(SSLSocketInst.type())
        .transform(SSLSocketInst.transformer())
        .type(SSLSocketStreamInst.inputStreamType())
        .transform(SSLSocketStreamInst.inputStreamTransformer())
        .type(SSLSocketStreamInst.outputStreamType())
        .transform(SSLSocketStreamInst.outputStreamTransformer())
        .type(SSLEngineInst.type())
        .transform(SSLEngineInst.transformer())
        .type(SocketChannelInst.type())
        .transform(SocketChannelInst.transformer())
        .type(NettySSLHandlerInst.type())
        .transform(NettySSLHandlerInst.transformer())
        .type(JavaExecutorInst.type())
        .transform(JavaExecutorInst.transformer())
        .type(JdkHttpClientInst.type())
        .transform(JdkHttpClientInst.transformer(optEnabled(opts, "httpHeaders")))
        .type(ApacheHttpClientInst.type())
        .transform(ApacheHttpClientInst.transformer(optEnabled(opts, "httpHeaders")))
        .type(CallableInst.type())
        .transform(CallableInst.transformer())
        .type(RunnableInst.type())
        .transform(RunnableInst.transformer())
        .type(JavaForkJoinTaskInst.type())
        .transform(JavaForkJoinTaskInst.transformer())
        .type(VirtualThreadInst.type())
        .transform(VirtualThreadInst.transformer());
  }

  // Decoration ignores synthetic methods by default and ForDeclaredMethods omits bridges.
  // Either can be the only implementation of a task's run() or call().
  private static final class DeclaredMethods extends MethodGraph.Compiler.AbstractBase {
    @Override
    public MethodGraph.Linked compile(TypeDefinition type, TypeDescription viewPoint) {
      return new MethodGraph.Linked.Delegation(
          MethodGraph.Simple.of(type.getDeclaredMethods().filter(isVirtual())),
          MethodGraph.Empty.INSTANCE,
          Collections.emptyMap());
    }
  }

  // Reflecting on signatures during transformation recursively loads other targets without
  // advice. Read the JVM's bytes lazily, reusing the already loaded hierarchy since custom
  // loaders need not expose class files for their supertypes.
  private static TypeDescription retransformationType(
      TypeDescription type,
      ClassFileLocator locator,
      ClassLoader loader,
      Retransformation retransformation) {
    TypePool.CacheProvider cache =
        new TypePool.CacheProvider.Simple() {
          @Override
          public TypePool.Resolution register(String name, TypePool.Resolution result) {
            // Fall back only when advice needs a loader-private signature type, e.g. a
            // custom Future. A cached miss would also break subsequent advice lookups.
            if (!result.isResolved()) {
              result = retransformation.resolveSignature(name, loader);
            }
            return super.register(name, result);
          }
        };

    if (type.getSuperClass() != null) {
      TypeDescription parent = type.getSuperClass().asErasure();
      cache.register(parent.getName(), new TypePool.Resolution.Simple(parent));
    }
    for (TypeDescription iface : type.getInterfaces().asErasures()) {
      cache.register(iface.getName(), new TypePool.Resolution.Simple(iface));
    }

    return new TypePool.Default.WithLazyResolution(cache, locator, TypePool.Default.ReaderMode.FAST)
        .describe(type.getName())
        .resolve();
  }

  // Only the installing thread drives discovery. Application threads can report types
  // that the new transformer has already matched while a snapshot is being processed.
  private static final class Discovery implements Iterator<Iterable<Class<?>>> {
    // A definition can pass the load hook before registration and finish after the first
    // snapshot. Check once more without waiting for all application class loading to stop.
    private static final int SNAPSHOT_COUNT = 2;

    private final Thread owner = Thread.currentThread();
    private final Instrumentation instrumentation;
    private final Map<ClassLoader, Set<String>> loadTimeMatches = new IdentityHashMap<>();
    private final Set<Class<?>> seen = new HashSet<>();
    private List<Class<?>> pending = new ArrayList<>();
    private int remainingSnapshots = SNAPSHOT_COUNT;

    Discovery(Instrumentation instrumentation) {
      this.instrumentation = instrumentation;
    }

    synchronized void recordLoad(ClassLoader loader, String name) {
      loadTimeMatches.computeIfAbsent(loader, ignored -> new HashSet<>()).add(name);
    }

    private synchronized boolean alreadyMatched(Class<?> type) {
      if (loadTimeMatches.isEmpty()) {
        return false;
      }
      Set<String> names = loadTimeMatches.get(type.getClassLoader());
      return names != null && names.contains(type.getName());
    }

    @Override
    public boolean hasNext() {
      return remainingSnapshots > 0 || !pending.isEmpty();
    }

    @Override
    public Iterable<Class<?>> next() {
      if (!hasNext()) {
        throw new NoSuchElementException();
      }
      if (pending.isEmpty()) {
        remainingSnapshots--;
        for (Class<?> type : instrumentation.getAllLoadedClasses()) {
          enqueue(type);
        }
      }
      List<Class<?>> group = pending;
      pending = new ArrayList<>();
      return group;
    }

    private boolean enqueue(Class<?> type) {
      if (type == null || !seen.add(type) || alreadyMatched(type)) {
        return false;
      }
      pending.add(type);
      return true;
    }

    // The fallback can also load the class or interface that declares an inherited run().
    void collectHierarchy(Class<?> type) {
      if (!enqueue(type)) {
        return;
      }
      collectHierarchy(type.getSuperclass());
      for (Class<?> iface : type.getInterfaces()) {
        collectHierarchy(iface);
      }
    }
  }

  private static final class Retransformation extends RedefinitionStrategy.Listener.Adapter {
    private final long start = System.nanoTime();
    private volatile Discovery discovery;
    private int selected;
    private int rejectedBatches;
    private int skipped;

    Iterable<Iterable<Class<?>>> discover(Instrumentation instrumentation) {
      Discovery groups = new Discovery(instrumentation);
      discovery = groups;
      return () -> groups;
    }

    void recordLoad(ClassLoader loader, String name) {
      Discovery active = discovery;
      if (active != null) {
        active.recordLoad(loader, name);
      }
    }

    TypePool.Resolution resolveSignature(String name, ClassLoader loader) {
      try {
        Class<?> type = Class.forName(name, false, loader);
        Discovery active = discovery;
        if (active != null && Thread.currentThread() == active.owner) {
          active.collectHierarchy(type);
        }
        return new TypePool.Resolution.Simple(TypeDescription.ForLoadedType.of(type));
      } catch (ClassNotFoundException | LinkageError ignored) {
        return new TypePool.Resolution.Illegal(name);
      }
    }

    @Override
    public void onComplete(
        int batches, List<Class<?>> types, Map<List<Class<?>>, Throwable> failures) {
      boolean complete = !discovery.hasNext();
      if (complete) {
        discovery = null;
      }

      if (!debugOn) {
        return;
      }

      selected += types.size();
      rejectedBatches += failures.size();
      for (List<Class<?>> batch : failures.keySet()) {
        if (batch.size() == 1) {
          skipped++;
        }
      }
      if (!complete) {
        return;
      }
      System.err.println(
          "Retransformation: selected="
              + selected
              + ", batches="
              + batches
              + ", rejectedBatches="
              + rejectedBatches
              + ", rejectedClasses="
              + skipped
              + ", elapsedMs="
              + TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start));
    }
  }

  // OBI reads this property from JVMs that already have an agent attached, to tell whether the
  // attached agent is the one it would inject.
  private static void publishVersion() {
    try {
      System.setProperty(AgentVersion.PROPERTY, AgentVersion.read());
    } catch (Exception x) {
      System.err.println("Failed to publish the agent version");
      x.printStackTrace(System.err);
    }
  }

  private static Map<String, String> parseArgs(String agentArgs) {
    Map<String, String> opts = new HashMap<>();
    if (agentArgs != null && !agentArgs.isEmpty()) {
      String[] options = agentArgs.split(",");
      for (String option : options) {
        String[] keyValue = option.split("=");
        if (keyValue.length == 2) {
          opts.put(keyValue[0], keyValue[1]);
        }
      }
    }

    return opts;
  }

  private static boolean optEnabled(Map<String, String> opts, String opt) {
    String optVal = opts.getOrDefault(opt, "");
    return optVal.toLowerCase(Locale.getDefault()).equals("true");
  }

  static long positiveLongOpt(Map<String, String> opts, String opt, long defaultValue) {
    try {
      long value = Long.parseLong(opts.getOrDefault(opt, ""));
      return value > 0 ? value : defaultValue;
    } catch (NumberFormatException ignored) {
      return defaultValue;
    }
  }

  // Main agent load and instrumentation code, this gets invoked directly with -javaagent on the
  // command line
  public static void premain(String agentArgs, Instrumentation inst) {
    String osName = System.getProperty("os.name").toLowerCase(Locale.getDefault());
    if (!osName.contains("linux")) {
      System.err.println(
          "OpenTelemetry eBPF Java Agent only supports Linux, ignoring load request");
      return;
    }

    synchronized (Agent.class) {
      // Check if agent is already loaded
      if (agentLoaded) {
        System.err.println("OpenTelemetry eBPF Java Agent already loaded, skipping initialization");
      }
      agentLoaded = true;
    }

    publishVersion();

    Map<String, String> opts = parseArgs(agentArgs);

    if (optEnabled(opts, "debug")) {
      Agent.debugOn = true;
    }

    try {
      initClassesThatNeedToBeBootstrapped();
      injectBootstrapClasses(inst);
      if (Agent.debugOn) {
        setupInstrumentationsDebugging();
      }
    } catch (Exception x) {
      System.err.println("Failed to load agent");
      x.printStackTrace(System.err);
      return;
    }

    builder(opts).installOn(inst);

    if (optEnabled(opts, "runtimeMetrics")) {
      try {
        JVMRuntimeMetrics.start(
            positiveLongOpt(
                opts,
                "runtimeMetricsIntervalNanos",
                JVMRuntimeMetrics.DEFAULT_SAMPLING_INTERVAL_NANOS));
      } catch (Throwable error) {
        System.err.println("Failed to start JVM runtime metrics");
        error.printStackTrace(System.err);
      }
    }
  }

  // Needed for Dynamic Agent Injection
  public static void agentmain(String args, Instrumentation inst) {
    premain(args, inst);
  }

  // Just a test method functionality, not used in the Agent
  public static void main(String[] args) {
    premain(null, ByteBuddyAgent.install());
  }

  private static void initClassesThatNeedToBeBootstrapped() throws Exception {
    // Load the helper classes
    Class.forName(ProxyOutputStream.class.getName());
    Class.forName(ProxyInputStream.class.getName());
    Class.forName(ConnectionInfo.class.getName());
    Class.forName(ThreadInfo.class.getName());
    Class.forName(IOCTLPacket.class.getName());
    Class.forName(OperationType.class.getName());
    Class.forName(Agent.class.getName());
    Class.forName(BytesWithLen.class.getName());
    Class.forName(Connection.class.getName());
    Class.forName(JdkHttpClientTask.class.getName());
    Class.forName(JdkHttpClientPropagation.class.getName());
    Class.forName(NettyChannelExtractor.class.getName());
    Class.forName(SSLStorage.class.getName());
    Class.forName(ByteBufferExtractor.class.getName());
    Class.forName(NativeMemory.class.getName());
    Class.forName(NativeLib.class.getName());
    Class.forName(CappedConcurrentHashMap.class.getName());

    loadNativeLibraryFromJar();
  }

  private static void injectBootstrapClasses(Instrumentation instrumentation) throws Exception {
    File tempDir = Files.createTempDirectory("obi-agent").toFile();
    // Delete on exit in case we throw some sort of exception
    tempDir.deleteOnExit();
    Map<TypeDescription, byte[]> typeMap = new java.util.HashMap<>();
    ClassLoader agentClassLoader = Agent.class.getClassLoader();

    ClassFileLocator locator =
        new ClassFileLocator.Compound(
            ClassFileLocator.ForClassLoader.ofSystemLoader(),
            ClassFileLocator.ForClassLoader.of(agentClassLoader),
            ClassFileLocator.ForClassLoader.ofPlatformLoader(),
            ClassFileLocator.ForClassLoader.ofBootLoader());

    for (Class<?> clazz : instrumentation.getAllLoadedClasses()) {
      TypeDescription desc = new TypeDescription.ForLoadedType(clazz);
      if (desc.getName().startsWith("io.opentelemetry.obi.")) {
        try {
          byte[] bytes = locator.locate(desc.getName()).resolve();
          typeMap.put(desc, bytes);
        } catch (Throwable ignored) {
        }
      }
    }

    // Apache advice must resolve the same bootstrap helper as the TLS advice. Loading an
    // agent-loader copy first would cache that distinct class in the application loader.
    TypeDescription apachePropagation =
        TypePool.Default.of(agentClassLoader)
            .describe("io.opentelemetry.obi.java.instrumentations.data.ApacheHttpClientPropagation")
            .resolve();
    typeMap.put(apachePropagation, locator.locate(apachePropagation.getName()).resolve());

    ClassInjector injector =
        ClassInjector.UsingInstrumentation.of(tempDir, BOOTSTRAP, instrumentation);
    injector.inject(typeMap);
    tempDir.delete();

    // After injecting into bootstrap, we need to ensure the native library is loaded
    // in the bootstrap classloader context
    try {
      // Load the Agent class from bootstrap classloader (initialize = true), (null = bootstrap)
      Class<?> bootstrapAgentClass = Class.forName("io.opentelemetry.obi.java.Agent", true, null);

      // Call the static loadNativeLibraryFromJar method on the bootstrap version
      java.lang.reflect.Method loadMethod =
          bootstrapAgentClass.getDeclaredMethod("loadNativeLibraryFromJar");
      loadMethod.setAccessible(true);
      loadMethod.invoke(null);

      if (Agent.debugOn) {
        System.err.println("Successfully loaded native library in bootstrap classloader");
      }

      // Force-initialize the BOOTSTRAP copies of every class on the
      // VirtualThread mount-advice emit path NOW: lazy classloading on the
      // mount path (JarFile synchronized I/O) can pin carriers and deadlock.
      for (String name :
          new String[] {
            io.opentelemetry.obi.java.ebpf.ThreadInfo.class.getName(),
            io.opentelemetry.obi.java.ebpf.IOCTLPacket.class.getName(),
            io.opentelemetry.obi.java.ebpf.OperationType.class.getName(),
            io.opentelemetry.obi.java.ebpf.NativeMemory.class.getName(),
          }) {
        Class.forName(name, true, null);
      }

      // Arm ThreadInfo's preallocated VT emit buffers on the BOOTSTRAP copy
      // (the one the VirtualThread advices resolve), now that its native
      // library binding is in place: the mount path must never allocate
      // direct memory (Bits.reserveMemory can System.gc/sleep).
      // A failed warmup (e.g. direct-memory pressure throwing an Error) must
      // not disable the whole agent: emitVtOp drops VT emits while the pool is
      // unarmed (degrading to carrier-tid keying), so catch Throwable and continue.
      try {
        Class<?> bootstrapThreadInfo =
            Class.forName(io.opentelemetry.obi.java.ebpf.ThreadInfo.class.getName(), true, null);
        bootstrapThreadInfo.getDeclaredMethod("initVtEmitPool").invoke(null);
      } catch (Throwable t) {
        System.err.println("Failed to arm VT emit buffers, VT correlation disabled: " + t);
      }
    } catch (Exception e) {
      if (Agent.debugOn) {
        System.err.println("Error initializing the JNI library" + e.getMessage());
      }
      throw e;
    }
  }

  // Picks the correct native library based on the
  private static String nativeLibraryResourcePath() {
    String arch = System.getProperty("os.arch").toLowerCase(Locale.ROOT);

    if (arch.equals("amd64") || arch.equals("x86_64")) {
      return "/native/linux-amd64/libobijni.so";
    }

    if (arch.equals("aarch64") || arch.equals("arm64")) {
      return "/native/linux-aarch64/libobijni.so";
    }

    throw new IllegalStateException("Unsupported architecture: " + arch);
  }

  // Package-private so it can be called from bootstrap classloader via reflection
  static void loadNativeLibraryFromJar() throws Exception {
    // Try to load from JAR
    InputStream libStream = Agent.class.getResourceAsStream(nativeLibraryResourcePath());
    if (libStream != null) {
      if (Agent.debugOn) {
        System.err.println("[Agent] Found library in JAR, extracting to temp file...");
      }

      // Extract to temp file
      File tempLib = File.createTempFile("libobijni", ".so");
      tempLib.deleteOnExit();

      try (java.io.FileOutputStream out = new java.io.FileOutputStream(tempLib)) {
        byte[] buffer = new byte[8192];
        int bytesRead;
        while ((bytesRead = libStream.read(buffer)) != -1) {
          out.write(buffer, 0, bytesRead);
        }
      } finally {
        libStream.close();
      }

      if (Agent.debugOn) {
        System.err.println("Extracted to: " + tempLib.getAbsolutePath());
        System.err.println("File size: " + tempLib.length() + " bytes");
        System.err.println("File exists: " + tempLib.exists());
        System.err.println("File readable: " + tempLib.canRead());
      }

      // Load from temp file
      System.load(tempLib.getAbsolutePath());
      if (Agent.debugOn) {
        System.err.println("Loaded native library from JAR: " + tempLib.getAbsolutePath());
      }
    } else {
      throw new Exception("agent not found in jar file");
    }
  }

  // Must be called after we've called injectBootstrapClasses
  public static void setupInstrumentationsDebugging() {
    try {
      Class<?> sslStorageClass =
          Class.forName("io.opentelemetry.obi.java.instrumentations.data.SSLStorage", true, null);
      Field debugOn = sslStorageClass.getDeclaredField("debugOn");
      debugOn.set(null, true);
      System.err.println("Setting up instrumentations debugging");
    } catch (Exception x) {
      System.err.println("Failed to setup instrumentation debugging");
      x.printStackTrace(System.err);
    }
  }
}
