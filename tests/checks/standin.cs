// Stand-ins for the checks of the connection itself (daemon.ps1): a PC that is shared, and a developer PC. They speak
// agentprobe's protocol (see Transport/SecureChannel.cs) and answer as they are told to: several PCs on one machine, an
// older version, a link that breaks in the middle of a file, a PC that sends what it was not asked for.
// Compiled by Windows PowerShell 5.1 (Add-Type): C# 5 and the .NET Framework only.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

namespace ApVerify
{
    /// <summary>A P-256 key, as agentprobe sends it and shows it.</summary>
    public sealed class WireKey
    {
        static readonly byte[] Start = { 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04 };
        public readonly CngKey Key;
        public WireKey(bool sign) { Key = CngKey.Create(sign ? CngAlgorithm.ECDsaP256 : CngAlgorithm.ECDiffieHellmanP256); }
        public byte[] Public { get { return Start.Concat(Key.Export(CngKeyBlobFormat.EccPublicBlob).Skip(8)).ToArray(); } }
        public string Fingerprint
        {
            get
            {
                using (var sha = SHA256.Create())
                {
                    var hex = BitConverter.ToString(sha.ComputeHash(Public), 0, 8).Replace("-", "");
                    return hex.Substring(0, 4) + "-" + hex.Substring(4, 4) + "-" + hex.Substring(8, 4) + "-" + hex.Substring(12, 4);
                }
            }
        }
        public static CngKey PeerEphemeral(byte[] spki) { return CngKey.Import(new byte[] { 0x45, 0x43, 0x4B, 0x31, 32, 0, 0, 0 }.Concat(spki.Skip(Start.Length)).ToArray(), CngKeyBlobFormat.EccPublicBlob); }
        public byte[] Sign(byte[] hash) { using (var e = new ECDsaCng(Key)) return e.SignHash(hash); }
    }

    /// <summary>The encrypted channel, either side.</summary>
    public sealed class Wire : IDisposable
    {
        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)] static extern int NCryptDeriveKey(SafeNCryptSecretHandle secret, string kdf, IntPtr list, byte[] key, int size, out int got, int flags);
        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)] static extern int BCryptOpenAlgorithmProvider(out IntPtr alg, string id, string provider, int flags);
        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)] static extern int BCryptSetProperty(IntPtr h, string name, byte[] value, int size, int flags);
        [DllImport("bcrypt.dll")] static extern int BCryptGenerateSymmetricKey(IntPtr alg, out IntPtr key, IntPtr obj, int objSize, byte[] secret, int size, int flags);
        [DllImport("bcrypt.dll")] static extern int BCryptEncrypt(IntPtr key, byte[] input, int size, ref AuthInfo info, IntPtr iv, int ivSize, byte[] output, int outSize, out int got, int flags);
        [DllImport("bcrypt.dll")] static extern int BCryptDecrypt(IntPtr key, byte[] input, int size, ref AuthInfo info, IntPtr iv, int ivSize, byte[] output, int outSize, out int got, int flags);
        [StructLayout(LayoutKind.Sequential)]
        struct AuthInfo { public int cbSize, version; public IntPtr nonce; public int nonceSize; public IntPtr auth; public int authSize; public IntPtr tag; public int tagSize; public IntPtr mac; public int macSize, aad; public long data; public int flags; }

        static void Ok(int status) { if (status != 0) throw new CryptographicException("0x" + status.ToString("X8")); }

        readonly TcpClient _tcp; readonly NetworkStream _s; readonly object _gate = new object();
        IntPtr _send, _recv; ulong _sent, _received;
        static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };

        Wire(TcpClient tcp) { _tcp = tcp; tcp.NoDelay = true; _s = tcp.GetStream(); }

        static byte[] Hello(byte[] key, byte[] eph)
        {
            var random = new byte[32]; using (var r = RandomNumberGenerator.Create()) r.GetBytes(random);
            return new byte[] { 0x41, 0x50, 0x52, 0x42, Version }.Concat(BitConverter.GetBytes((ushort)key.Length)).Concat(key).Concat(BitConverter.GetBytes((ushort)eph.Length)).Concat(eph).Concat(random).ToArray();
        }
        public static byte Version = 1;
        const int Body = 5 + 2 + 91 + 2 + 91 + 32;
        static byte[] Ephemeral(byte[] hello) { return hello.Skip(5 + 2 + 91 + 2).Take(91).ToArray(); }
        static byte[] Transcript(byte[] m1, byte[] m2, string role)
        {
            using (var sha = SHA256.Create()) return sha.ComputeHash(Encoding.ASCII.GetBytes("agentprobe-handshake-v1").Concat(m1).Concat(m2).Concat(Encoding.ASCII.GetBytes(role)).ToArray());
        }

        /// <summary>As a shared PC dials in.</summary>
        public static Wire Dial(int port, WireKey me)
        {
            var w = new Wire(new TcpClient("127.0.0.1", port));
            var eph = new WireKey(false);
            var m1 = Hello(me.Public, eph.Public);
            w.Blob(m1);
            var m2 = w.Blob();
            w.Blob(me.Sign(Transcript(m1, m2, "initiator")));
            w.Keys(eph, Ephemeral(m2), m1, m2, true);
            return w;
        }

        /// <summary>As a developer PC answers.</summary>
        public static Wire Answer(TcpClient tcp, WireKey me)
        {
            var w = new Wire(tcp);
            var m1 = w.Blob();
            var eph = new WireKey(false);
            var body = Hello(me.Public, eph.Public);
            var sig = me.Sign(Transcript(m1, body, "responder"));
            var m2 = body.Concat(BitConverter.GetBytes((ushort)sig.Length)).Concat(sig).ToArray();
            w.Blob(m2);
            w.Blob();
            w.Keys(eph, Ephemeral(m1), m1, m2, false);
            return w;
        }

        void Keys(WireKey mine, byte[] theirs, byte[] m1, byte[] m2, bool dialled)
        {
            var secret = new byte[32]; int got;
            using (var dh = new ECDiffieHellmanCng(mine.Key)) using (var agreed = dh.DeriveSecretAgreementHandle(WireKey.PeerEphemeral(theirs))) Ok(NCryptDeriveKey(agreed, "TRUNCATE", IntPtr.Zero, secret, 32, out got, 0));
            Array.Reverse(secret);
            var info = Encoding.ASCII.GetBytes("agentprobe traffic keys v1");
            byte[] prk, a, b;
            using (var h = new HMACSHA256(Transcript(m1, m2, "keys"))) prk = h.ComputeHash(secret);
            using (var h = new HMACSHA256(prk)) a = h.ComputeHash(info.Concat(new byte[] { 1 }).ToArray());
            using (var h = new HMACSHA256(prk)) b = h.ComputeHash(a.Concat(info).Concat(new byte[] { 2 }).ToArray());
            _send = Aes(dialled ? a : b); _recv = Aes(dialled ? b : a);
        }

        static IntPtr Aes(byte[] key)
        {
            IntPtr alg, k;
            Ok(BCryptOpenAlgorithmProvider(out alg, "AES", null, 0));
            var gcm = Encoding.Unicode.GetBytes("ChainingModeGCM\0");
            Ok(BCryptSetProperty(alg, "ChainingMode", gcm, gcm.Length, 0));
            Ok(BCryptGenerateSymmetricKey(alg, out k, IntPtr.Zero, 0, key, key.Length, 0));
            return k;
        }

        static byte[] Crypt(IntPtr key, ulong counter, byte[] data, byte[] tag, bool encrypt)
        {
            var nonce = new byte[4].Concat(BitConverter.GetBytes(counter)).ToArray();
            var pn = GCHandle.Alloc(nonce, GCHandleType.Pinned); var pt = GCHandle.Alloc(tag, GCHandleType.Pinned);
            try
            {
                var i = new AuthInfo { version = 1, nonce = pn.AddrOfPinnedObject(), nonceSize = 12, tag = pt.AddrOfPinnedObject(), tagSize = 16 };
                i.cbSize = Marshal.SizeOf(i);
                var result = new byte[data.Length]; int got;
                Ok(encrypt ? BCryptEncrypt(key, data, data.Length, ref i, IntPtr.Zero, 0, result, result.Length, out got, 0) : BCryptDecrypt(key, data, data.Length, ref i, IntPtr.Zero, 0, result, result.Length, out got, 0));
                return result;
            }
            finally { pn.Free(); pt.Free(); }
        }

        void Blob(byte[] data) { _s.Write(BitConverter.GetBytes(data.Length), 0, 4); _s.Write(data, 0, data.Length); }
        byte[] Blob() { return Exactly(BitConverter.ToInt32(Exactly(4), 0)); }
        byte[] Exactly(int n)
        {
            var b = new byte[n];
            for (var at = 0; at < n;) { var got = _s.Read(b, at, n - at); if (got == 0) throw new EndOfStreamException(); at += got; }
            return b;
        }

        void Frame(byte[] plain)
        {
            lock (_gate)
            {
                var tag = new byte[16]; var cipher = Crypt(_send, _sent++, plain, tag, true);
                var all = BitConverter.GetBytes(plain.Length + 16).Concat(cipher).Concat(tag).ToArray();
                _s.Write(all, 0, all.Length);
            }
        }

        public void Send(Dictionary<string, object> message) { Frame(new byte[] { 1 }.Concat(Encoding.UTF8.GetBytes(Json.Serialize(message))).ToArray()); }
        public void Data(int id, byte[] data, bool eof) { Frame(new byte[] { 2 }.Concat(BitConverter.GetBytes(id)).Concat(new[] { eof ? (byte)1 : (byte)0 }).Concat(data).ToArray()); }

        /// <summary>The next message; a piece of a file comes as type "data" with its length and whether it is the last.</summary>
        public Dictionary<string, object> Next()
        {
            var all = Exactly(BitConverter.ToInt32(Exactly(4), 0));
            var plain = Crypt(_recv, _received++, all.Take(all.Length - 16).ToArray(), all.Skip(all.Length - 16).ToArray(), false);
            if (plain[0] == 1) return Json.Deserialize<Dictionary<string, object>>(Encoding.UTF8.GetString(plain, 1, plain.Length - 1));
            return new Dictionary<string, object> { { "type", "data" }, { "id", BitConverter.ToInt32(plain, 1) }, { "eof", plain[5] != 0 }, { "size", (long)plain.Length - 6 } };
        }

        public void Dispose() { _tcp.Close(); }
    }

    public static class Clients
    {
        /// <summary>Opens a named pipe and closes it at once, over and over, from several threads: some close it before it was taken.</summary>
        public static int HangUp(string pipe, int threads, int each)
        {
            var opened = 0;
            var all = Enumerable.Range(0, threads).Select(n => new Thread(() =>
            {
                for (var i = 0; i < each; i++)
                {
                    try { using (var c = new System.IO.Pipes.NamedPipeClientStream(".", pipe, System.IO.Pipes.PipeDirection.InOut)) { c.Connect(300); Interlocked.Increment(ref opened); } }
                    catch (TimeoutException) { return; }
                    catch (IOException) { }
                }
            })).ToList();
            foreach (var one in all) one.Start();
            foreach (var one in all) one.Join();
            return opened;
        }
    }

    /// <summary>A shared PC. What it does with a command is in <see cref="Does"/>, by the command's name.</summary>
    public sealed class SharedPc
    {
        readonly int _port; WireKey _key = new WireKey(true); readonly object _gate = new object();
        readonly List<string> _got = new List<string>(); Wire _wire; int _runs;
        public readonly Dictionary<string, string> Info = new Dictionary<string, string>();

        /// <summary>
        /// Steps separated by newlines: "out TEXT", "many N" (that many pieces of output), "file NAME CONTENT" (waits for the
        /// answer when the developer PC gives one), "sleep MS", "break MS" (the connection is gone for that long), "restart MS"
        /// (so is agentprobe there), "hold" (no answer), "exit N" (steps after it still happen; without one: exit 0).
        /// "\e" in a text is the escape character.
        /// </summary>
        public readonly Dictionary<string, string> Does = new Dictionary<string, string>();
        readonly Dictionary<int, ManualResetEvent> _stored = new Dictionary<int, ManualResetEvent>();

        public SharedPc(int port, string name, string machine)
        {
            _port = port;
            Info["name"] = name; Info["machine"] = machine; Info["user"] = "tester"; Info["admin"] = "0"; Info["os"] = "Windows"; Info["kept"] = "1"; Info["resumed"] = "0";
            Restart();
        }

        /// <summary>Another PC, made from a copy of this one's disk: it took the key and the machine id along.</summary>
        public SharedPc Clone() { Thread.Sleep(20); return new SharedPc(_port, Info["name"], Info["machine"]) { _key = _key }; }

        /// <summary>agentprobe is started again there: another session, which counts its runs from 1.</summary>
        public void Restart() { Drop(); Info["started"] = DateTime.UtcNow.Ticks.ToString(); _runs = 0; }

        /// <summary>What it was sent since the last time this was asked, one per line: "exec --script hostname".</summary>
        public string Got { get { lock (_got) { var all = string.Join("\n", _got); _got.Clear(); return all; } } }

        public void Connect()
        {
            var w = Wire.Dial(_port, _key);
            var info = new Dictionary<string, object>(); foreach (var i in Info) info[i.Key] = i.Value;
            w.Send(new Dictionary<string, object> { { "type", "hello" }, { "info", info } });
            lock (_gate) _wire = w;
            new Thread(() => Serve(w)) { IsBackground = true }.Start();
            new Thread(() => { try { while (true) { Thread.Sleep(5000); w.Send(new Dictionary<string, object> { { "type", "stat" }, { "info", new Dictionary<string, object> { { "cpu", "1" } } } }); } } catch (Exception) { } }) { IsBackground = true }.Start();
        }

        public void Drop() { lock (_gate) { if (_wire != null) _wire.Dispose(); _wire = null; } }

        void Note(string what) { lock (_got) _got.Add(what); }

        void Serve(Wire w)
        {
            try
            {
                while (true)
                {
                    var m = w.Next();
                    var type = (string)m["type"];
                    var id = m.ContainsKey("id") ? Convert.ToInt32(m["id"]) : 0;
                    if (type == "run")
                    {
                        var args = m.ContainsKey("args") ? string.Join(" ", ((System.Collections.IEnumerable)m["args"]).Cast<object>()) : "";
                        Note((m["tool"] + " " + args).Trim());
                        new Thread(() => { try { Run(w, id, (string)m["tool"]); } catch (Exception) { } }) { IsBackground = true }.Start();
                    }
                    else if (type == "stored") { Note("stored " + (m.ContainsKey("code") ? m["code"] : 0)); lock (_stored) if (_stored.ContainsKey(id)) _stored[id].Set(); }
                    else if (type == "hello") { } // how the developer PC calls itself: no command
                    else if (type != "data") Note(type);
                    else if ((bool)m["eof"]) { Note("file arrived"); Say(w, id, "out", "stored it\n", 0); Say(w, id, "exit", null, 0); }
                }
            }
            catch (Exception) { }
        }

        static void Say(Wire w, int id, string type, string text, int code)
        {
            var m = new Dictionary<string, object> { { "type", type }, { "id", id } };
            if (text != null) m["text"] = text;
            if (code != 0) m["code"] = code;
            w.Send(m);
        }

        void Run(Wire w, int id, string tool)
        {
            Say(w, id, "started", null, Interlocked.Increment(ref _runs));
            string does; if (!Does.TryGetValue(tool, out does)) does = "exit 0";
            var answered = false;
            foreach (var step in does.Split('\n'))
            {
                var word = step.Split(' ')[0]; var rest = step.Length > word.Length ? step.Substring(word.Length + 1).Replace("\\e", "\x1b").Replace("\\r", "\r") : "";
                if (word == "out") Say(w, id, "out", rest + "\n", 0);
                else if (word == "many") { for (var i = 0; i < int.Parse(rest); i++) Say(w, id, "out", new string('.', 200) + i + "\n", 0); Note("sent"); }
                else if (word == "sleep") Thread.Sleep(int.Parse(rest));
                else if (word == "hold") return;
                else if (word == "break") { answered = true; Drop(); Thread.Sleep(int.Parse(rest)); Connect(); }
                else if (word == "restart") { answered = true; Restart(); Thread.Sleep(int.Parse(rest)); Connect(); }
                else if (word == "exit") { answered = true; Say(w, id, "exit", null, int.Parse(rest)); }
                else if (word == "file")
                {
                    var name = rest.Split(' ')[0]; var answer = new ManualResetEvent(false);
                    lock (_stored) _stored[id] = answer;
                    var content = Encoding.ASCII.GetBytes(rest.Substring(name.Length).TrimStart(' '));
                    w.Send(new Dictionary<string, object> { { "type", "blob" }, { "id", id }, { "name", name }, { "size", content.Length }, { "confirm", true } });
                    w.Data(id, content, false); w.Data(id, new byte[0], true);
                    answer.WaitOne(3000);
                }
            }

            if (!answered) Say(w, id, "exit", null, 0);
        }
    }

    /// <summary>A developer PC: found by `agentprobe share` on its port, and in control of when the connection ends.</summary>
    public sealed class DeveloperPc : IDisposable
    {
        public readonly WireKey Key = new WireKey(true);
        readonly TcpListener _tcp; readonly UdpClient _udp; Wire _wire; int _id;

        public DeveloperPc(int port)
        {
            _tcp = new TcpListener(IPAddress.Any, port); _tcp.Start();
            _udp = new UdpClient(port);
            var reply = Encoding.UTF8.GetBytes("agentprobe-here {\"name\":\"DEV-PC\",\"user\":\"tester\",\"fp\":\"" + Key.Fingerprint + "\",\"port\":\"" + port + "\",\"ver\":\"0.0.1\"}");
            new Thread(() => { while (true) { try { var from = new IPEndPoint(IPAddress.Any, 0); _udp.Receive(ref from); _udp.Send(reply, reply.Length, from); } catch (ObjectDisposedException) { return; } catch (SocketException) { if (_udp.Client == null) return; } } }) { IsBackground = true }.Start();
        }

        /// <summary>Waits for the shared PC to connect (again). False when it does not.</summary>
        public bool Accept(int seconds)
        {
            for (var until = DateTime.UtcNow.AddSeconds(seconds); DateTime.UtcNow < until; Thread.Sleep(50))
            {
                if (!_tcp.Pending()) continue;
                try { var w = Wire.Answer(_tcp.AcceptTcpClient(), Key); if ((string)w.Next()["type"] != "hello") continue; _wire = w; return true; }
                catch (IOException) { }
            }
            return false;
        }

        /// <summary>Runs a command there: its output, then "[exit N]".</summary>
        /// <param name="confirm">Say that files are answered, as the versions do that know it.</param>
        /// <param name="then">What to do once a file has arrived: "stored", "not stored", "drop", or "" for nothing.</param>
        public string Run(string tool, string[] args, bool confirm, string then)
        {
            var id = ++_id; var said = new StringBuilder();
            var m = new Dictionary<string, object> { { "type", "run" }, { "id", id }, { "tool", tool }, { "args", args } };
            if (confirm) m["confirm"] = true;
            _wire.Send(m);
            while (true)
            {
                Dictionary<string, object> r;
                try { r = _wire.Next(); } catch (IOException) { return said + "[lost]"; }
                if (!r.ContainsKey("id") || Convert.ToInt32(r["id"]) != id) continue;
                var type = (string)r["type"];
                if (type == "out") said.Append(r["text"]);
                else if (type == "exit") return said + "[exit " + (r.ContainsKey("code") ? r["code"] : 0) + "]";
                else if (type == "data" && (bool)r["eof"])
                {
                    said.Append("[file]");
                    if (then == "drop") { _wire.Dispose(); return said + "[dropped]"; }
                    if (then.Length > 0) _wire.Send(new Dictionary<string, object> { { "type", "stored" }, { "id", id }, { "code", then == "stored" ? 0 : 1 } });
                }
            }
        }

        public void Dispose() { if (_wire != null) _wire.Dispose(); _tcp.Stop(); _udp.Close(); }
    }
}
