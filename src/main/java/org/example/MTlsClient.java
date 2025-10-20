package org.example;

import javax.net.ssl.*;
import java.io.*;
import java.security.KeyStore;

public class MTlsClient {
    public static void main(String[] args) throws Exception {
        System.out.println("当前工作目录 = " + System.getProperty("user.dir"));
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
