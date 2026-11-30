package com.example.siteblocker

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.Executors

/**
 * Local "DNS sinkhole" VPN. Only DNS traffic is routed into the tunnel.
 * Blocked domains (and all their subdomains) get an NXDOMAIN answer;
 * everything else is forwarded to a real DNS server.
 */
class BlockerVpnService : VpnService() {

    companion object {
        const val ACTION_STOP = "com.example.siteblocker.STOP"
        private const val VPN_ADDR = "10.0.0.2"
        private const val DNS_ADDR = "10.0.0.1"
        private const val UPSTREAM_DNS = "1.1.1.1"
    }

    private var tun: ParcelFileDescriptor? = null
    private var output: FileOutputStream? = null
    @Volatile private var running = false
    private val blocked = HashSet<String>()
    private val pool = Executors.newFixedThreadPool(8)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            val until = getSharedPreferences("prefs", MODE_PRIVATE).getLong("lockUntil", 0L)
            if (System.currentTimeMillis() >= until) stopVpn()
            return START_NOT_STICKY
        }
        if (!running) startVpn()
        return START_STICKY
    }

    override fun onDestroy() {
        running = false
        try { tun?.close() } catch (_: Exception) {}
        super.onDestroy()
    }

    private fun loadBlocklist() {
        blocked.clear()
        resources.openRawResource(R.raw.blocklist).bufferedReader().useLines { lines ->
            lines.map { it.trim().lowercase() }
                .filter { it.isNotEmpty() }
                .forEach { blocked.add(it) }
        }
    }

    private fun startVpn() {
        loadBlocklist()
        val pfd = Builder()
            .setSession("Site Blocker")
            .addAddress(VPN_ADDR, 32)
            .addDnsServer(DNS_ADDR)
            .addRoute(DNS_ADDR, 32)
            .establish() ?: return
        tun = pfd
        running = true
        val fd = pfd.fileDescriptor
        output = FileOutputStream(fd)
        Thread {
            val input = FileInputStream(fd)
            val buf = ByteArray(32767)
            while (running) {
                val n = try { input.read(buf) } catch (e: Exception) { break }
                if (n > 0) handlePacket(buf.copyOf(n))
            }
        }.start()
    }

    private fun stopVpn() {
        running = false
        try { tun?.close() } catch (_: Exception) {}
        tun = null
        stopSelf()
    }

    private fun u16(b: ByteArray, o: Int): Int =
        ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)

    private fun handlePacket(p: ByteArray) {
        if (p.size < 28 || (p[0].toInt() shr 4) != 4) return        // IPv4 only
        val ihl = (p[0].toInt() and 0x0F) * 4
        if (p[9].toInt() != 17 || p.size < ihl + 8) return           // UDP only
        val srcPort = u16(p, ihl)
        val dstPort = u16(p, ihl + 2)
        if (dstPort != 53) return
        val udpLen = u16(p, ihl + 4)
        val dnsStart = ihl + 8
        val dnsEnd = minOf(p.size, ihl + udpLen)
        if (dnsEnd - dnsStart < 12) return
        val srcIp = p.copyOfRange(12, 16)
        val dstIp = p.copyOfRange(16, 20)
        val dns = p.copyOfRange(dnsStart, dnsEnd)

        pool.execute {
            val reply = (try { resolve(dns) } catch (e: Exception) { null }) ?: return@execute
            val pkt = buildPacket(dstIp, srcIp, dstPort, srcPort, reply)
            synchronized(this) {
                try { output?.write(pkt) } catch (_: Exception) {}
            }
        }
    }

    private fun resolve(dns: ByteArray): ByteArray? {
        val q = parseQuestion(dns) ?: return forward(dns)
        val (name, qEnd) = q
        if (isBlocked(name)) {
            val r = dns.copyOf(qEnd)
            r[2] = (0x80 or (dns[2].toInt() and 0x01)).toByte()   // response, keep RD bit
            r[3] = 0x83.toByte()                                  // RA + NXDOMAIN
            for (i in 6..11) r[i] = 0                             // no answer/authority/extra
            return r
        }
        return forward(dns)
    }

    private fun isBlocked(name: String): Boolean {
        var d = name.lowercase().trimEnd('.')
        while (true) {
            if (d in blocked) return true
            val i = d.indexOf('.')
            if (i < 0) return false
            d = d.substring(i + 1)
        }
    }

    /** Returns (domain name, length of DNS message up to end of question section). */
    private fun parseQuestion(d: ByteArray): Pair<String, Int>? {
        var i = 12
        val sb = StringBuilder()
        while (i < d.size) {
            val l = d[i].toInt() and 0xFF
            if (l == 0) { i++; break }
            if (l and 0xC0 != 0 || i + 1 + l > d.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(d, i + 1, l, Charsets.US_ASCII))
            i += 1 + l
        }
        if (i + 4 > d.size) return null
        return Pair(sb.toString(), i + 4)
    }

    private fun forward(dns: ByteArray): ByteArray? {
        DatagramSocket().use { s ->
            protect(s)                       // keep this socket OUTSIDE the tunnel
            s.soTimeout = 4000
            s.connect(InetAddress.getByName(UPSTREAM_DNS), 53)
            s.send(DatagramPacket(dns, dns.size))
            val buf = ByteArray(4096)
            val resp = DatagramPacket(buf, buf.size)
            s.receive(resp)
            return buf.copyOf(resp.length)
        }
    }

    private fun buildPacket(src: ByteArray, dst: ByteArray, sPort: Int, dPort: Int, payload: ByteArray): ByteArray {
        val total = 28 + payload.size
        val b = ByteArray(total)
        b[0] = 0x45
        b[2] = (total shr 8).toByte(); b[3] = total.toByte()
        b[8] = 64                // TTL
        b[9] = 17                // UDP
        System.arraycopy(src, 0, b, 12, 4)
        System.arraycopy(dst, 0, b, 16, 4)
        val ck = checksum(b, 0, 20)
        b[10] = (ck shr 8).toByte(); b[11] = ck.toByte()
        b[20] = (sPort shr 8).toByte(); b[21] = sPort.toByte()
        b[22] = (dPort shr 8).toByte(); b[23] = dPort.toByte()
        val udpLen = 8 + payload.size
        b[24] = (udpLen shr 8).toByte(); b[25] = udpLen.toByte()
        // UDP checksum left as 0 (allowed for IPv4)
        System.arraycopy(payload, 0, b, 28, payload.size)
        return b
    }

    private fun checksum(b: ByteArray, off: Int, len: Int): Int {
        var sum = 0
        var i = off
        while (i < off + len) {
            sum += ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
            i += 2
        }
        while (sum shr 16 != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv() and 0xFFFF
    }
}
