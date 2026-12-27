using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

[assembly: DisableRuntimeMarshalling]

namespace Snap.Hutao.Remastered.Hardening
{
    public static class HardeningCrypto
    {
        public const string Prefix = "enc1:";

        // Pure primitive P/Invoke signatures (100% blittable under DisableRuntimeMarshalling):
        // DATA_BLOB layout on x64: offset 0 = int cbData (4B), offset 4 = pad (4B), offset 8 = IntPtr pbData (8B) => 16B total.
        // Using IntPtr.Size handles both x64 (8) and x86 (4) exact C ABI alignment.
        [DllImport("crypt32.dll", ExactSpelling = true)]
        private static extern int CryptProtectData(
            IntPtr pDataIn,
            IntPtr szDataDescr,
            IntPtr pOptionalEntropy,
            IntPtr pvReserved,
            IntPtr pPromptStruct,
            uint dwFlags,
            IntPtr pDataOut);

        [DllImport("crypt32.dll", ExactSpelling = true)]
        private static extern int CryptUnprotectData(
            IntPtr pDataIn,
            IntPtr ppszDataDescr,
            IntPtr pOptionalEntropy,
            IntPtr pvReserved,
            IntPtr pPromptStruct,
            uint dwFlags,
            IntPtr pDataOut);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern IntPtr LocalFree(IntPtr hMem);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern uint GetLastError();

        private const uint CRYPTPROTECT_UI_FORBIDDEN = 0x1;

        public static bool IsProtected(string stored)
        {
            return !string.IsNullOrEmpty(stored) && stored.StartsWith(Prefix, StringComparison.Ordinal);
        }

        private static byte[] ProtectBytes(byte[] plain)
        {
            int blobSize = IntPtr.Size * 2;
            IntPtr dataPtr = IntPtr.Zero;
            IntPtr blobIn = IntPtr.Zero;
            IntPtr blobOut = IntPtr.Zero;
            try
            {
                dataPtr = Marshal.AllocHGlobal(Math.Max(1, plain.Length));
                Marshal.Copy(plain, 0, dataPtr, plain.Length);
                blobIn = Marshal.AllocHGlobal(blobSize);
                blobOut = Marshal.AllocHGlobal(blobSize);
                Marshal.WriteInt32(blobIn, 0, plain.Length);
                Marshal.WriteIntPtr(blobIn, IntPtr.Size, dataPtr);
                Marshal.WriteInt32(blobOut, 0, 0);
                Marshal.WriteIntPtr(blobOut, IntPtr.Size, IntPtr.Zero);

                if (CryptProtectData(blobIn, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, blobOut) == 0)
                {
                    throw new InvalidOperationException("CryptProtectData failed: Win32=" + GetLastError());
                }

                int outLen = Marshal.ReadInt32(blobOut, 0);
                IntPtr outPtr = Marshal.ReadIntPtr(blobOut, IntPtr.Size);
                try
                {
                    byte[] result = new byte[outLen];
                    if (outLen > 0 && outPtr != IntPtr.Zero)
                    {
                        Marshal.Copy(outPtr, result, 0, outLen);
                    }
                    return result;
                }
                finally
                {
                    if (outPtr != IntPtr.Zero) LocalFree(outPtr);
                }
            }
            finally
            {
                if (blobOut != IntPtr.Zero) Marshal.FreeHGlobal(blobOut);
                if (blobIn != IntPtr.Zero) Marshal.FreeHGlobal(blobIn);
                if (dataPtr != IntPtr.Zero) Marshal.FreeHGlobal(dataPtr);
            }
        }

        private static byte[] UnprotectBytes(byte[] cipher)
        {
            int blobSize = IntPtr.Size * 2;
            IntPtr dataPtr = IntPtr.Zero;
            IntPtr blobIn = IntPtr.Zero;
            IntPtr blobOut = IntPtr.Zero;
            try
            {
                dataPtr = Marshal.AllocHGlobal(Math.Max(1, cipher.Length));
                Marshal.Copy(cipher, 0, dataPtr, cipher.Length);
                blobIn = Marshal.AllocHGlobal(blobSize);
                blobOut = Marshal.AllocHGlobal(blobSize);
                Marshal.WriteInt32(blobIn, 0, cipher.Length);
                Marshal.WriteIntPtr(blobIn, IntPtr.Size, dataPtr);
                Marshal.WriteInt32(blobOut, 0, 0);
                Marshal.WriteIntPtr(blobOut, IntPtr.Size, IntPtr.Zero);

                if (CryptUnprotectData(blobIn, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, blobOut) == 0)
                {
                    throw new InvalidOperationException("CryptUnprotectData failed: Win32=" + GetLastError());
                }

                int outLen = Marshal.ReadInt32(blobOut, 0);
                IntPtr outPtr = Marshal.ReadIntPtr(blobOut, IntPtr.Size);
                try
                {
                    byte[] result = new byte[outLen];
                    if (outLen > 0 && outPtr != IntPtr.Zero)
                    {
                        Marshal.Copy(outPtr, result, 0, outLen);
                    }
                    return result;
                }
                finally
                {
                    if (outPtr != IntPtr.Zero) LocalFree(outPtr);
                }
            }
            finally
            {
                if (blobOut != IntPtr.Zero) Marshal.FreeHGlobal(blobOut);
                if (blobIn != IntPtr.Zero) Marshal.FreeHGlobal(blobIn);
                if (dataPtr != IntPtr.Zero) Marshal.FreeHGlobal(dataPtr);
            }
        }

        public static string ProtectString(string plain)
        {
            if (plain == null) return null;
            if (plain.Length == 0) return string.Empty;
            byte[] enc = ProtectBytes(Encoding.UTF8.GetBytes(plain));
            return Prefix + Convert.ToBase64String(enc);
        }

        public static string UnprotectString(string stored)
        {
            if (string.IsNullOrEmpty(stored)) return stored;
            if (!stored.StartsWith(Prefix, StringComparison.Ordinal)) return stored;
            try
            {
                byte[] raw = Convert.FromBase64String(stored.Substring(Prefix.Length));
                byte[] plain = UnprotectBytes(raw);
                return Encoding.UTF8.GetString(plain);
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException("胡桃账号 Cookie 凭据解密失败（可能是其他 Windows 用户的密文或数据损坏），请重新登录该账号。", ex);
            }
        }
    }
}
