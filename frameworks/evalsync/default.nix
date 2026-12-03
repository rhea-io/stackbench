# stdenv: the C++ library's (deps/libs's native.stdenv, of the CPU of the stacks it links into).
{ pkgs, pyproject-nix, uv2nix, pyproject-build-systems, stdenv ? pkgs.stdenv }:

let
  # The sources without this recipe (as deps/libs's sourceOf; evalsync is
  # outside the libs), so editing it moves no build of them.
  source = pkgs.lib.cleanSourceWith {
    src = pkgs.lib.cleanSource ./.;
    filter = path: _: path != toString ./default.nix;
  };

  # C++ evalsync library
  cpp = stdenv.mkDerivation {
    pname = "evalsync-cpp";
    version = "0.1.0";

    src = source;

    sourceRoot = "source/cpp";

    nativeBuildInputs = with pkgs; [
      cmake
    ];

    preConfigure = ''
      # Copy proto directory to current directory and update CMakeLists.txt to find it
      cp -r ../proto .
      sed -i 's|PROTO_SRC_DIR "''${CMAKE_CURRENT_SOURCE_DIR}/../proto"|PROTO_SRC_DIR "''${CMAKE_CURRENT_SOURCE_DIR}/proto"|' CMakeLists.txt
    '';

    buildInputs = with pkgs; [
      zeromq
      cppzmq
      libsodium
      protobuf
      zlib
      gtest
    ];

    propagatedBuildInputs = with pkgs; [
      zeromq
      libsodium
      cppzmq
      protobuf
      zlib
    ];
  };

  # Python evalsync package using uv2nix
  workspace = uv2nix.lib.workspace.loadWorkspace { workspaceRoot = ./python; };

  overlay = workspace.mkPyprojectOverlay {
    sourcePreference = "wheel";
  };

  python = pkgs.python312;

  pythonSet = (pkgs.callPackage pyproject-nix.build.packages {
    inherit python;
  }).overrideScope (
    pkgs.lib.composeManyExtensions [
      pyproject-build-systems.overlays.default
      overlay
    ]
  );

  pythonPkg = pythonSet.mkVirtualEnv "evalsync-env" {
    evalsync = [ ];
  };

  jzmqVersion = "3.1.1-SNAPSHOT";

  jzmq = pkgs.stdenv.mkDerivation {
    pname = "jzmq";
    version = jzmqVersion;

    src = pkgs.fetchFromGitHub {
      owner = "zeromq";
      repo = "jzmq";
      rev = "00e699eff7bcd5a837048c016ec46990b338afb8";
      hash = "sha256-ag0iyEBGOqMrNpfnTe4J6SKTLUKFl9vVOlJoz6uLpbA=";
    };

    nativeBuildInputs = with pkgs; [
      autoconf
      automake
      jdk8
      libtool
      m4
      pkg-config
      pkg-config-unwrapped
      strip-nondeterminism
    ];

    buildInputs = with pkgs; [
      zeromq
    ];

    configurePhase = ''
      runHook preConfigure

      cd jzmq-jni
      aclocal_dir="${pkgs.pkg-config-unwrapped}/share/aclocal"
      libtoolize --force --copy
      aclocal -I config -I "$aclocal_dir"
      autoreconf --install --force -I config -I "$aclocal_dir"
      ./configure --prefix=$out --with-zeromq=${pkgs.zeromq}

      runHook postConfigure
    '';

    buildPhase = ''
      runHook preBuild

      make -j$NIX_BUILD_CORES

      cd ..
      mkdir -p build/jzmq-core-classes
      javac -source 8 -target 8 \
        -cp jzmq-jni/src/main/c++/zmq.jar \
        -d build/jzmq-core-classes \
        $(find jzmq-core/src/main/java -name '*.java' | sort)
      jar cf build/jzmq-core-${jzmqVersion}.jar -C build/jzmq-core-classes .
      strip-nondeterminism --type zip \
        jzmq-jni/src/main/c++/zmq.jar \
        build/jzmq-core-${jzmqVersion}.jar

      runHook postBuild
    '';

    installPhase = ''
      runHook preInstall

      cd jzmq-jni
      make install
      cd ..

      install -Dm644 jzmq-jni/src/main/c++/zmq.jar \
        $out/share/java/jzmq-jni-${jzmqVersion}.jar
      install -Dm644 build/jzmq-core-${jzmqVersion}.jar \
        $out/share/java/jzmq-core-${jzmqVersion}.jar

      mkdir -p $out/share/maven-repository/org/zeromq/jzmq-jni/${jzmqVersion}
      cat > $out/share/maven-repository/org/zeromq/jzmq-jni/${jzmqVersion}/jzmq-jni-${jzmqVersion}.pom <<EOF
      <?xml version="1.0" encoding="UTF-8"?>
      <project xmlns="http://maven.apache.org/POM/4.0.0"
               xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
               xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
        <modelVersion>4.0.0</modelVersion>
        <groupId>org.zeromq</groupId>
        <artifactId>jzmq-jni</artifactId>
        <version>${jzmqVersion}</version>
      </project>
      EOF
      install -Dm644 $out/share/java/jzmq-jni-${jzmqVersion}.jar \
        $out/share/maven-repository/org/zeromq/jzmq-jni/${jzmqVersion}/jzmq-jni-${jzmqVersion}.jar
      mkdir -p $out/share/maven-repository/org/zeromq/jzmq-core/${jzmqVersion}
      cat > $out/share/maven-repository/org/zeromq/jzmq-core/${jzmqVersion}/jzmq-core-${jzmqVersion}.pom <<EOF
      <?xml version="1.0" encoding="UTF-8"?>
      <project xmlns="http://maven.apache.org/POM/4.0.0"
               xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
               xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
        <modelVersion>4.0.0</modelVersion>
        <groupId>org.zeromq</groupId>
        <artifactId>jzmq-core</artifactId>
        <version>${jzmqVersion}</version>
        <dependencies>
          <dependency>
            <groupId>org.zeromq</groupId>
            <artifactId>jzmq-jni</artifactId>
            <version>${jzmqVersion}</version>
          </dependency>
        </dependencies>
      </project>
      EOF
      install -Dm644 $out/share/java/jzmq-core-${jzmqVersion}.jar \
        $out/share/maven-repository/org/zeromq/jzmq-core/${jzmqVersion}/jzmq-core-${jzmqVersion}.jar

      runHook postInstall
    '';

    meta = with pkgs.lib; {
      description = "Native libzmq Java bindings";
      homepage = "https://github.com/zeromq/jzmq";
      license = licenses.lgpl3Plus;
      platforms = platforms.linux;
    };
  };

  java = pkgs.maven.buildMavenPackage {
    pname = "evalsync-java";
    version = "0.1.0";

    src = source;
    sourceRoot = "source/java";
    mvnHash = "sha256-avZ1zErTiowJSgKQx05rMOYU3WnLWRSCYBYvXfGvNa8=";
    mvnParameters = "-Djzmq.native.library.path=${jzmq}/lib";

    mvnFetchExtraArgs.preBuild = ''
      mkdir -p "$out/.m2/org/zeromq"
      cp -r ${jzmq}/share/maven-repository/org/zeromq/* "$out/.m2/org/zeromq/"
    '';

    installPhase = ''
      runHook preInstall

      install -Dm644 target/evalsync-java-0.1.0.jar \
        $out/share/java/evalsync-java-0.1.0.jar
      install -Dm644 pom.xml \
        $out/share/maven-repository/io/rhea/evalsync-java/0.1.0/evalsync-java-0.1.0.pom
      install -Dm644 target/evalsync-java-0.1.0.jar \
        $out/share/maven-repository/io/rhea/evalsync-java/0.1.0/evalsync-java-0.1.0.jar
      cp -r ${jzmq}/share/maven-repository/org $out/share/maven-repository/
      mkdir -p $out/share/maven-repository/com/google
      cp -r $fetchedMavenDeps/.m2/com/google/protobuf $out/share/maven-repository/com/google/
      cp -r ${jzmq}/lib $out/

      runHook postInstall
    '';

    meta = with pkgs.lib; {
      description = "Java client library for evalsync benchmark coordination";
      homepage = "https://github.com/rhea-io/stackbench/tree/main/frameworks/evalsync";
      license = licenses.mit;
      platforms = platforms.linux;
    };
  };

  # Combined package
  combined = pkgs.symlinkJoin {
    name = "evalsync-combined";
    paths = [ cpp pythonPkg ];

    postBuild = ''
      mkdir -p $out/bin
      ln -sf ${pythonPkg}/bin/evalsyncli $out/bin/evalsyncli
    '';

    meta = with pkgs.lib; {
      description = "Complete evalsync package with C++ library and Python CLI";
      homepage = "https://github.com/netstackbench/evalsync";
      license = licenses.mit;
    };
  };

in
{
  inherit cpp combined java jzmq;
  python = pythonPkg;

  # Function to create evalsync with custom options (for future extensibility)
  make = {}: combined;
}
