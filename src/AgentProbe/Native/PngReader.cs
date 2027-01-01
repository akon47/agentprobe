using System.Buffers.Binary;
using System.IO.Compression;

namespace AgentProbe.Native;

/// <summary>
/// Minimal PNG decoder for comparing screenshots: 8-bit RGB or RGBA, not interlaced (what agentprobe writes, and what
/// an image editor writes when such a file is saved again). Returns top-down RGB, three bytes per pixel.
/// </summary>
internal static class PngReader
{
    public static (byte[] rgb, int width, int height)? Read(string path, out string? problem)
    {
        problem = null;
        byte[] file;
        try
        {
            file = File.ReadAllBytes(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            problem = ex.Message;
            return null;
        }

        if (file.Length < 33 || !file.AsSpan(0, 8).SequenceEqual<byte>([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]))
        {
            problem = "not a PNG file";
            return null;
        }

        int width = 0, height = 0, channels = 0;
        using var compressed = new MemoryStream();
        for (var at = 8; at + 12 <= file.Length;)
        {
            var length = BinaryPrimitives.ReadInt32BigEndian(file.AsSpan(at));
            var type = System.Text.Encoding.ASCII.GetString(file, at + 4, 4);
            if (length < 0 || at + 12 + (long)length > file.Length) break;
            var data = file.AsSpan(at + 8, length);
            if (type == "IHDR")
            {
                if (length != 13)
                {
                    problem = "its header is damaged";
                    return null;
                }

                width = BinaryPrimitives.ReadInt32BigEndian(data);
                height = BinaryPrimitives.ReadInt32BigEndian(data[4..]);
                channels = data[9] switch { 2 => 3, 6 => 4, _ => 0 };
                if (data[8] != 8 || channels == 0 || data[12] != 0)
                {
                    problem = "a kind of PNG that is not compared (it must be 8-bit RGB or RGBA, not interlaced; a screenshot agentprobe saved is)";
                    return null;
                }
            }
            else if (type == "IDAT")
            {
                compressed.Write(data);
            }
            else if (type == "IEND")
            {
                break;
            }

            at += 12 + length;
        }

        if (width <= 0 || height <= 0 || (long)width * height > 200_000_000)
        {
            problem = "no usable image header";
            return null;
        }

        var stride = width * channels;
        var raw = new byte[(long)(stride + 1) * height];
        compressed.Position = 0;
        try
        {
            using var z = new ZLibStream(compressed, CompressionMode.Decompress);
            z.ReadExactly(raw);
        }
        catch (Exception ex) when (ex is InvalidDataException or EndOfStreamException)
        {
            problem = "its image data is damaged or cut short";
            return null;
        }

        // Undo the row filters in place, then drop the filter bytes (and an alpha channel).
        var rgb = new byte[(long)width * height * 3];
        var previous = new byte[stride];
        var row = new byte[stride];
        for (var y = 0; y < height; y++)
        {
            var filter = raw[y * (stride + 1)];
            raw.AsSpan((y * (stride + 1)) + 1, stride).CopyTo(row);
            for (var i = 0; i < stride; i++)
            {
                int left = i >= channels ? row[i - channels] : 0, up = previous[i], upLeft = i >= channels ? previous[i - channels] : 0;
                row[i] = filter switch
                {
                    1 => (byte)(row[i] + left),
                    2 => (byte)(row[i] + up),
                    3 => (byte)(row[i] + ((left + up) >> 1)),
                    4 => (byte)(row[i] + Paeth(left, up, upLeft)),
                    _ => row[i],
                };
            }

            for (int x = 0, o = y * width * 3; x < width; x++, o += 3)
            {
                rgb[o] = row[x * channels];
                rgb[o + 1] = row[(x * channels) + 1];
                rgb[o + 2] = row[(x * channels) + 2];
            }

            (previous, row) = (row, previous);
        }

        return (rgb, width, height);
    }

    private static int Paeth(int a, int b, int c)
    {
        var p = a + b - c;
        int pa = Math.Abs(p - a), pb = Math.Abs(p - b), pc = Math.Abs(p - c);
        return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
    }
}
