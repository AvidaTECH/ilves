using System.Text;

byte[] data = Encoding.UTF8.GetBytes("hello");
Report("DotNetEncrypt", DotNetEncrypt.Run(data));
Report("DotNetSign", DotNetSign.Run(data));
Report("BouncyCastle encrypt", BouncyCastle.Encrypt(data));
Report("BouncyCastle sign", BouncyCastle.Sign(data));

static void Report(string name, bool ran) => Console.WriteLine((ran ? "ok " : "not supported on this platform: ") + name);
