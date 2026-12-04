ARG JAVA_AGENT_SOURCE=javaagent-builder

# Build the Java agent and bundle JNI libraries for both supported architectures.
FROM golang:1.27.3@sha256:2920bb124f1a2e12a1d39f0cab756ae0068441ee1da7655dec7f5e374944095b AS jni-builder
COPY --from=gradle:9.9.3-jdk21-noble@sha256:be954da5046fedf58bc6f46cea659fded9e5ce7c66af2ce7a249ec2906ce8b03 /opt/java/openjdk/include /opt/java/include
WORKDIR /build
COPY pkg/internal/java/agent/src/main/c/ src/main/c/
COPY pkg/internal/java/agent/Makefile.jni Makefile.jni

# Install the cross compile toolchain
RUN apt update
RUN case "$(uname -m)" in \
      x86_64) CROSS_CC_PKG=gcc-aarch64-linux-gnu ;; \
      aarch64) CROSS_CC_PKG=gcc-x86-64-linux-gnu ;; \
      *)     CC=gcc ;; \
    esac && \
    apt-get install $CROSS_CC_PKG -y

# Own architecture
RUN case "$(uname -m)" in \
      x86_64) SLUG=linux-amd64 ;; \
      aarch64) SLUG=linux-aarch64 ;; \
      *)     CC=gcc ;; \
    esac && \
    make -f Makefile.jni CC=gcc JAVA_HOME=/opt/java JNI_HEADERS_DIR=src/main/c BUILD_DIR=build/jni/$SLUG TARGET_DIR=target/classes/native/$SLUG

# Cross-compile the other
RUN case "$(uname -m)" in \
      x86_64) CC=aarch64-linux-gnu-gcc \
             SLUG=linux-aarch64 ;; \
      aarch64) CC=x86_64-linux-gnu-gcc \
             SLUG=linux-amd64 ;; \
      *)     CC=gcc ;; \
    esac && \
    make -f Makefile.jni CC=$CC JAVA_HOME=/opt/java JNI_HEADERS_DIR=src/main/c BUILD_DIR=build/jni/$SLUG TARGET_DIR=target/classes/native/$SLUG

# Build the Java OBI agent
FROM gradle:9.9.3-jdk21-noble@sha256:be954da5046fedf58bc6f46cea659fded9e5ce7c66af2ce7a249ec2906ce8b03 AS javaagent-builder

WORKDIR /build

# Copy build files
COPY pkg/internal/java .
# Pre-built native library from jni-builder stage
COPY --from=jni-builder /build/target/classes/native/linux-amd64/libobijni.so agent/target/classes/native/linux-amd64/libobijni.so
COPY --from=jni-builder /build/target/classes/native/linux-aarch64/libobijni.so agent/target/classes/native/linux-aarch64/libobijni.so

# Build the project (skip native lib compilation, already done above)
RUN gradle build -x buildNativeLib-amd64 -x buildNativeLib-aarch64 --no-daemon

# CI supplies a cached source-built agent; local builds use javaagent-builder.
FROM scratch AS javaagent-prebuilt
COPY pkg/internal/java/embedded/obi-java-agent.jar /build/build/obi-java-agent.jar

FROM ${JAVA_AGENT_SOURCE} AS javaagent

# Development version of the beyla Dockerfile that compiles for coverage
# and allows retrieving coverage files.
# The production-ready minimal image is in the project root's dockerfile.
FROM golang:1.27.3@sha256:2920bb124f1a2e12a1d39f0cab756ae0068441ee1da7655dec7f5e374944095b AS builder

ARG TARGETARCH

ENV GOARCH=$TARGETARCH

WORKDIR /src

# Download modules before copying sources, so source changes reuse the cached
# module layer instead of re-downloading everything
COPY go.mod go.sum ./
RUN go mod download

# Copy the go manifests and source
COPY .git/ .git/
COPY bpf/ bpf/
COPY cmd/ cmd/
COPY internal/goabi/ internal/goabi/
COPY internal/goversion/ internal/goversion/
COPY internal/config/ internal/config/
COPY internal/dwarfutil/ internal/dwarfutil/
COPY internal/rustabi/ internal/rustabi/
COPY pkg/ pkg/
COPY Makefile Makefile
COPY --from=javaagent /build/build/obi-java-agent.jar /src/pkg/internal/java/embedded/obi-java-agent.jar

# Build
RUN test "$(head -c 2 pkg/internal/java/embedded/obi-java-agent.jar)" = PK && \
    make compile-for-coverage

# inspects OBI's BPF maps and restricts its syscalls in the integration tests
COPY internal/test/integration/components/obi/testtool/ internal/test/integration/components/obi/testtool/
RUN go build -buildvcs=false -o bin/obitesttool ./internal/test/integration/components/obi/testtool/

# Create final image from minimal + built binary
FROM ubuntu@sha256:d1e2e92c075e5ca139d51a140fff46f84315c0fdce203eab2807c7e495eff4f9

COPY --from=builder /src/bin/obi /obi
COPY --from=builder /src/bin/obitesttool /obitesttool

ENTRYPOINT [ "/obi" ]
