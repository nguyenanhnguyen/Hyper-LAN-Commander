using System.Globalization;
using System.Text;

namespace networkApp
{
    /// <summary>
    /// Sanitizes peer-controlled identifiers (host names, file names) before display or use.
    /// Principle: an identifier must render exactly as it is — strip control and Unicode
    /// format characters (bidi overrides such as U+202E, zero-width joiners), which enable
    /// "invoice‮fdp.exe" → "invoiceexe.pdf" extension spoofing (CWE-451).
    /// Free text (chat) is not passed through here: RTL languages legitimately need bidi marks.
    /// </summary>
    public static class TextGuard
    {
        public static string SafeLabel(string? value, int maxLength)
        {
            if (string.IsNullOrEmpty(value)) return "";
            var sb = new StringBuilder(System.Math.Min(value.Length, maxLength));
            foreach (char c in value)
            {
                if (sb.Length >= maxLength) break;
                var cat = char.GetUnicodeCategory(c);
                if (cat is UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.LineSeparator
                        or UnicodeCategory.ParagraphSeparator or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned)
                    continue;
                sb.Append(char.IsWhiteSpace(c) ? ' ' : c);
            }
            return sb.ToString().Trim();
        }
    }
}
