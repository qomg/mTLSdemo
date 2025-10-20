package org.example;

import javax.net.ssl.*;
import java.io.*;
import java.security.KeyStore;

public class MTlsServer {
    public static void main(String[] args) throws Exception {
        System.out.println("当前工作目录 = " + System.getProperty("user.dir"));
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
