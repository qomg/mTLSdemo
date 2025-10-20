**Java 实现 mTLS 双向认证的完整示例**

下面给出基于 **Java 原生 SSLSocket** 的最小可运行示例，包含服务端与客户端双向认证（证书由同一 **CA** 签发），并附关键说明与常见问题排查。

---

**一 证书与密钥准备（keytool 方式）**

- 生成根 CA（自签名）
```bash
keytool -genkeypair \
  -alias ca-root \
  -keyalg RSA -keysize 2048 -validity 3650 \
  -keystore ca.jks -storepass ca1234 -keypass ca1234 \
  -dname "CN=MyCA,O=MyOrg,L=MyCity,ST=MyState,C=CN" \
  -ext bc:c
keytool -exportcert \
  -alias ca-root -keystore ca.jks -storepass ca1234 -rfc -file ca.cer
```

- 生成服务端密钥与证书并签名
```bash
keytool -genkeypair \
  -alias server -keyalg RSA -keysize 2048 -validity 365 \
  -keystore server.jks -storepass server123 -keypass server123 \
  -dname "CN=Server,O=MyOrg,L=MyCity,ST=MyState,C=CN"
keytool -certreq -alias server -keystore server.jks -storepass server123 -file server.csr
keytool -gencert \
  -alias ca-root -keystore ca.jks -storepass ca1234 \
  -infile server.csr -outfile server.cer -validity 365
keytool -importcert -alias ca-root -keystore server.jks -storepass server123 -file ca.cer -noprompt
keytool -importcert -alias server -keystore server.jks -storepass server123 -file server.cer -noprompt
```

- 生成客户端密钥与证书并签名
```bash
keytool -genkeypair \
  -alias client -keyalg RSA -keysize 2048 -validity 365 \
  -keystore client.jks -storepass client123 -keypass client123 \
  -dname "CN=Client,O=MyOrg,L=MyCity,ST=MyState,C=CN"
keytool -certreq -alias client -keystore client.jks -storepass client123 -file client.csr
keytool -gencert \
  -alias ca-root -keystore ca.jks -storepass ca1234 \
  -infile client.csr -outfile client.cer -validity 365
keytool -importcert -alias ca-root -keystore client.jks -storepass client123 -file ca.cer -noprompt
keytool -importcert -alias client -keystore client.jks -storepass client123 -file client.cer -noprompt
```

要点：服务端与客户端各自导入 **CA 根证书** 到信任库；服务端密钥库包含服务器证书链，客户端密钥库包含客户端证书链。也可用 **PKCS12** 替代 **JKS**（命令将 -storetype 指定为 PKCS12）。

---

**二 服务端代码示例（SSLSocket + 强制客户端证书）**

```java
import javax.net.ssl.*;
import java.io.*;
import java.security.KeyStore;

public class MTlsServer {
    public static void main(String[] args) throws Exception {
        // 1) 加载服务端密钥库（含私钥与证书）
        KeyStore ks = KeyStore.getInstance("JKS");
        try (InputStream kis = new FileInputStream("server.jks")) {
            ks.load(kis, "server123".toCharArray());
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, "server123".toCharArray());

        // 2) 加载信任库（仅 CA 根证书，用于验证客户端证书）
        KeyStore ts = KeyStore.getInstance("JKS");
        try (InputStream tis = new FileInputStream("ca.jks")) {
            ts.load(tis, "ca1234".toCharArray());
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);

        // 3) 构建 SSLContext（服务端强制校验客户端证书）
        SSLContext sslCtx = SSLContext.getInstance("TLS");
        sslCtx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);

        // 4) 启动服务端
        SSLServerSocketFactory ssf = sslCtx.getServerSocketFactory();
        try (SSLServerSocket serverSocket = (SSLServerSocket) ssf.createServerSocket(8443)) {
            System.out.println("MTLS Server listening on 8443 (want/client-auth=TRUE enforced by trust+key managers)");

            while (true) {
                try (SSLSocket socket = (SSLSocket) serverSocket.accept()) {
                    socket.startHandshake(); // 触发握手（可捕获握手异常）

                    // 可选：打印协商信息
                    SSLSession s = socket.getSession();
                    System.out.printf("Session: cipher=%s, protocol=%s%n", s.getCipherSuite(), s.getProtocol());

                    BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()));
                    PrintWriter out = new PrintWriter(socket.getOutputStream(), true);
                    String line;
                    while ((line = in.readLine()) != null) {
                        System.out.println("Received: " + line);
                        out.println("Echo: " + line);
                    }
                } catch (SSLHandshakeException e) {
                    System.err.println("Handshake failed: " + e.getMessage());
                }
            }
        }
    }
}
```

说明：服务端通过加载“仅含 CA 根证书”的信任库并在握手时校验客户端证书，实现“强制 mTLS”。如需更细粒度控制（如证书吊销、主机名校验），可自定义 X509TrustManager。

---

**三 客户端代码示例（SSLSocket + 携带客户端证书）**

```java
import javax.net.ssl.*;
import java.io.*;
import java.security.KeyStore;

public class MTlsClient {
    public static void main(String[] args) throws Exception {
        // 1) 加载客户端密钥库（含私钥与证书）
        KeyStore ks = KeyStore.getInstance("JKS");
        try (InputStream kis = new FileInputStream("client.jks")) {
            ks.load(kis, "client123".toCharArray());
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, "client123".toCharArray());

        // 2) 加载信任库（仅 CA 根证书，用于验证服务端证书）
        KeyStore ts = KeyStore.getInstance("JKS");
        try (InputStream tis = new FileInputStream("ca.jks")) {
            ts.load(tis, "ca1234".toCharArray());
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);

        // 3) 构建 SSLContext（客户端出示自己的证书）
        SSLContext sslCtx = SSLContext.getInstance("TLS");
        sslCtx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);

        // 4) 连接并通信
        SSLSocketFactory sf = sslCtx.getSocketFactory();
        try (SSLSocket socket = (SSLSocket) sf.createSocket("localhost", 8443)) {
            socket.startHandshake();

            SSLSession s = socket.getSession();
            System.out.printf("Connected: cipher=%s, protocol=%s%n", s.getCipherSuite(), s.getProtocol());

            PrintWriter out = new PrintWriter(socket.getOutputStream(), true);
            BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()));

            out.println("Hello from Client (mTLS)");
            System.out.println("Server says: " + in.readLine());
        }
    }
}
```

说明：客户端加载自己的密钥库（含私钥/证书）与信任库（含 **CA**），在握手时自动发送客户端证书，服务端据此完成身份校验。

---

**四 常见问题与排查要点**

- 证书与主机名：默认 **HostnameVerifier** 会校验证书 **CN/SAN** 与连接主机名。测试时可将服务端证书的 **CN** 设为 **localhost**，或使用 **/etc/hosts** 将域名指向 **127.0.0.1**；生产请使用有效域名与证书链。
- 协议与套件：建议显式启用 **TLSv1.2/1.3**，禁用不安全套件；在代码或启动参数中设置系统属性（如 https.protocols、jdk.tls.client.protocols）。
- 密钥库格式：**JKS** 与 **PKCS12** 均可；现代 JDK 默认 **PKCS12**。示例命令中已给出 **PKCS12** 用法，替换类型即可。
- 异常定位：握手失败优先查看握手异常与日志（证书链不完整、信任链缺失、密码错误、SNI/主机名不匹配等），必要时开启 SSL 调试：-Djavax.net.debug=ssl,handshake。
- 信任策略：服务端/客户端“信任库”只需导入 **CA 根证书**，无需逐个导入对方证书；新增客户端/服务端只需用同一 **CA** 签发并导入其证书即可。