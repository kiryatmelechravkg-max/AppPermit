namespace AppPermit.Poc;

static class Program
{
    static int Main(string[] args)
    {
        if (args.Length == 0) { Console.Error.WriteLine("usage: PocTool <command> [--opt value]"); return 2; }
        var o = H.Opts(args, 1);
        try
        {
            return args[0] switch
            {
                "poc1" => Poc1.Run(o),
                "poc2" => Poc2.Run(o),
                _ => Cmd.Dispatch(args[0], o),
            };
        }
        catch (Exception ex)
        {
            try { if (o.ContainsKey("out")) H.WriteOut(o, new { fatal = ex.GetType().Name + ": " + ex.Message }); } catch { }
            Console.Error.WriteLine("FATAL " + ex);
            return 99;
        }
    }
}
