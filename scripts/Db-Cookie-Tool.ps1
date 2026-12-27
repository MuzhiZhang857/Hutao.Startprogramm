# Db-Cookie-Tool.ps1
# 用途：在胡桃关闭时，对 Userdata.db 的 users 表 CookieToken/Ltoken/Stoken 列做本机 DPAPI 加密或解密还原。
# 改进：sqlite3_open_v2 改用 UTF-8 字节数组（NUL 结尾），支持中文/非 ASCII 路径；绝不打印任何 Cookie 或密文明文。

if (-not ('WinSqliteDpapi' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class WinSqliteDpapi
{
    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptProtectData(ref DataBlob pIn, IntPtr descr, IntPtr entropy, IntPtr reserved, IntPtr prompt, uint flags, out DataBlob pOut);

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptUnprotectData(ref DataBlob pIn, IntPtr descr, IntPtr entropy, IntPtr reserved, IntPtr prompt, uint flags, out DataBlob pOut);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern int sqlite3_open_v2(byte[] filenameUtf8, out IntPtr db, int flags, IntPtr zvfs);

    [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern int sqlite3_close(IntPtr db);

    [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
    private static extern int sqlite3_exec(IntPtr db, string sql, IntPtr callback, IntPtr arg, out IntPtr errmsg);

    [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern void sqlite3_free(IntPtr ptr);

    [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
    private static extern int sqlite3_prepare_v2(IntPtr db, string sql, int nbyte, out IntPtr stmt, IntPtr tail);

    [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern int sqlite3_step(IntPtr stmt);

    [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern int sqlite3_finalize(IntPtr stmt);

    [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern long sqlite3_column_int64(IntPtr stmt, int col);

    [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr sqlite3_column_text(IntPtr stmt, int col);

    [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern int sqlite3_column_bytes(IntPtr stmt, int col);

    [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern int sqlite3_bind_text(IntPtr stmt, int idx, byte[] val, int nbyte, IntPtr destructor);

    [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern int sqlite3_bind_int64(IntPtr stmt, int idx, long val);

    [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern int sqlite3_reset(IntPtr stmt);

    [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern int sqlite3_bind_null(IntPtr stmt, int idx);

    private const int SQLITE_OK = 0;
    private const int SQLITE_ROW = 100;
    private const int SQLITE_DONE = 101;
    private const int SQLITE_OPEN_READWRITE = 0x2;
    private const int SQLITE_OPEN_FULLMUTEX = 0x10000;
    private const uint CRYPTPROTECT_UI_FORBIDDEN = 0x1;
    private static readonly IntPtr SQLITE_TRANSIENT = new IntPtr(-1);

    private static byte[] ToUtf8Z(string s)
    {
        byte[] raw = Encoding.UTF8.GetBytes(s);
        byte[] buf = new byte[raw.Length + 1];
        Buffer.BlockCopy(raw, 0, buf, 0, raw.Length);
        return buf;
    }

    private static byte[] ProtectBytes(byte[] plain)
    {
        IntPtr ptr = IntPtr.Zero;
        try
        {
            ptr = Marshal.AllocHGlobal(Math.Max(1, plain.Length));
            Marshal.Copy(plain, 0, ptr, plain.Length);
            DataBlob input = new DataBlob { cbData = plain.Length, pbData = ptr };
            DataBlob output;
            if (!CryptProtectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, out output))
                throw new Exception("CryptProtectData failed: " + Marshal.GetLastWin32Error());
            try
            {
                byte[] r = new byte[output.cbData];
                Marshal.Copy(output.pbData, r, 0, output.cbData);
                return r;
            }
            finally { if (output.pbData != IntPtr.Zero) LocalFree(output.pbData); }
        }
        finally { if (ptr != IntPtr.Zero) Marshal.FreeHGlobal(ptr); }
    }

    private static byte[] UnprotectBytes(byte[] cipher)
    {
        IntPtr ptr = IntPtr.Zero;
        try
        {
            ptr = Marshal.AllocHGlobal(Math.Max(1, cipher.Length));
            Marshal.Copy(cipher, 0, ptr, cipher.Length);
            DataBlob input = new DataBlob { cbData = cipher.Length, pbData = ptr };
            DataBlob output;
            if (!CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, out output))
                throw new Exception("CryptUnprotectData failed: " + Marshal.GetLastWin32Error());
            try
            {
                byte[] r = new byte[output.cbData];
                Marshal.Copy(output.pbData, r, 0, output.cbData);
                return r;
            }
            finally { if (output.pbData != IntPtr.Zero) LocalFree(output.pbData); }
        }
        finally { if (ptr != IntPtr.Zero) Marshal.FreeHGlobal(ptr); }
    }

    private static string ProtectStr(string s)
    {
        if (string.IsNullOrEmpty(s) || s.StartsWith("enc1:", StringComparison.Ordinal)) return s;
        return "enc1:" + Convert.ToBase64String(ProtectBytes(Encoding.UTF8.GetBytes(s)));
    }

    private static string UnprotectStr(string s)
    {
        if (string.IsNullOrEmpty(s) || !s.StartsWith("enc1:", StringComparison.Ordinal)) return s;
        byte[] raw = Convert.FromBase64String(s.Substring(5));
        return Encoding.UTF8.GetString(UnprotectBytes(raw));
    }

    private static string ReadColText(IntPtr stmt, int col)
    {
        IntPtr p = sqlite3_column_text(stmt, col);
        int len = sqlite3_column_bytes(stmt, col);
        if (p == IntPtr.Zero) return null;
        if (len <= 0) return string.Empty;
        byte[] buf = new byte[len];
        Marshal.Copy(p, buf, 0, len);
        return Encoding.UTF8.GetString(buf);
    }

    private static void ExecChecked(IntPtr db, string sql)
    {
        IntPtr err = IntPtr.Zero;
        int rc = sqlite3_exec(db, sql, IntPtr.Zero, IntPtr.Zero, out err);
        if (rc != SQLITE_OK)
        {
            string msg = err != IntPtr.Zero ? Marshal.PtrToStringAnsi(err) : ("rc=" + rc);
            if (err != IntPtr.Zero) sqlite3_free(err);
            throw new Exception("SQLite exec failed: " + msg);
        }
    }

    public static string Migrate(string dbPath, string direction)
    {
        IntPtr db = IntPtr.Zero;
        int rc = sqlite3_open_v2(ToUtf8Z(dbPath), out db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, IntPtr.Zero);
        if (rc != SQLITE_OK)
        {
            if (db != IntPtr.Zero) sqlite3_close(db);
            throw new Exception("无法打开数据库（权限不足或正被占用）: rc=" + rc);
        }
        var newValues = new Dictionary<long, string[]>();
        int encCount = 0;
        int decCount = 0;
        try
        {
            ExecChecked(db, "PRAGMA busy_timeout = 5000;");
            ExecChecked(db, "BEGIN IMMEDIATE;");

            IntPtr sel = IntPtr.Zero;
            if (sqlite3_prepare_v2(db, "SELECT rowid, CookieToken, Ltoken, Stoken FROM users;", -1, out sel, IntPtr.Zero) != SQLITE_OK)
                throw new Exception("读取 users 表失败（表结构不匹配）");
            try
            {
                while ((rc = sqlite3_step(sel)) == SQLITE_ROW)
                {
                    long rid = sqlite3_column_int64(sel, 0);
                    newValues[rid] = new string[3];
                    for (int c = 0; c < 3; c++)
                    {
                        string orig = ReadColText(sel, c + 1);
                        string val = direction == "Encrypt" ? ProtectStr(orig) : UnprotectStr(orig);
                        newValues[rid][c] = val;
                        if (!string.Equals(orig, val, StringComparison.Ordinal))
                        {
                            if (direction == "Encrypt") encCount++; else decCount++;
                        }
                    }
                }
            }
            finally { sqlite3_finalize(sel); }

            if ((direction == "Encrypt" && encCount == 0) || (direction == "Decrypt" && decCount == 0))
            {
                ExecChecked(db, "ROLLBACK;");
                return string.Format("EncryptedCells=0, DecryptedCells=0 (Already {0}ed)", direction);
            }

            IntPtr upd = IntPtr.Zero;
            if (sqlite3_prepare_v2(db, "UPDATE users SET CookieToken = ?, Ltoken = ?, Stoken = ? WHERE rowid = ?;", -1, out upd, IntPtr.Zero) != SQLITE_OK)
                throw new Exception("准备 UPDATE 失败");
            try
            {
                foreach (var kv in newValues)
                {
                    for (int c = 0; c < 3; c++)
                    {
                        if (kv.Value[c] == null)
                        {
                            if (sqlite3_bind_null(upd, c + 1) != SQLITE_OK) throw new Exception("bind_null 失败");
                        }
                        else
                        {
                            byte[] bytes = Encoding.UTF8.GetBytes(kv.Value[c]);
                            if (sqlite3_bind_text(upd, c + 1, bytes, bytes.Length, SQLITE_TRANSIENT) != SQLITE_OK)
                                throw new Exception("bind_text 失败");
                        }
                    }
                    sqlite3_bind_int64(upd, 4, kv.Key);
                    if (sqlite3_step(upd) != SQLITE_DONE) throw new Exception("执行 UPDATE 失败");
                    sqlite3_reset(upd);
                }
            }
            finally { sqlite3_finalize(upd); }

            ExecChecked(db, "COMMIT;");
            return string.Format("EncryptedCells={0}, DecryptedCells={1}", encCount, decCount);
        }
        catch
        {
            try { ExecChecked(db, "ROLLBACK;"); } catch { }
            throw;
        }
        finally
        {
            if (db != IntPtr.Zero) sqlite3_close(db);
        }
    }
}
'@ -ErrorAction Stop
}

function Invoke-CookieDbMigration {
  param(
    [Parameter(Mandatory=$true)][string]$DbPath,
    [Parameter(Mandatory=$true)][ValidateSet('Encrypt','Decrypt')][string]$Direction
  )
  if (-not (Test-Path -LiteralPath $DbPath)) { throw "数据库不存在: $DbPath" }
  return [WinSqliteDpapi]::Migrate($DbPath, $Direction)
}
