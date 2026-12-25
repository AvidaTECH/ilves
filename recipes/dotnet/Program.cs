using System.Text;

byte[] data = Encoding.UTF8.GetBytes("hello");
Report("DotNetEncrypt", DotNetEncrypt.Run(data));
Report("DotNetSign", DotNetSign.Run(data));
Report("BouncyCastle encrypt", BouncyCastle.Encrypt(data));
Report("BouncyCastle sign", BouncyCastle.Sign(data));

static void Report(string name, bool ran)
{
    // The checks set this, so that a missing algorithm fails instead of being skipped.
    if (!ran && Environment.GetEnvironmentVariable("REQUIRE_ALL") == "1") throw new PlatformNotSupportedException(name);
    Console.WriteLine((ran ? "ok " : "not supported on this platform: ") + name);
}
