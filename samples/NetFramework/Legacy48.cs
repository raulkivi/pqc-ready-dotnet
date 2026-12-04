using System.Net;
using System.Security.Cryptography;

namespace NetFramework
{
    // The constructs a .NET Framework 4.x code base typically carries; each tagged line is the finding.
    public static class Legacy48
    {
        public static int Exercise()
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls; // PQC004
            using (var rsa = new RSACryptoServiceProvider()) // PQC001 PQC010 (1024-bit default)
            using (var sha1 = new SHA1Managed()) // PQC011
            {
                return rsa.KeySize + sha1.HashSize;
            }
        }
    }
}
