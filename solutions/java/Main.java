import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.function.Supplier;

/**
 * Runs one challenge: java -cp .build/java Main &lt;number&gt;.
 *
 * Prints a JSON trace to stdout: {challenge, language, answer, elapsed_us, data}.
 */
public class Main {
    public static void main(String[] args) {
        int n = Integer.parseInt(args[0]);
        Supplier<Lib.Result> solve = switch (n) {
            case 1 -> C01::solve;
            case 2 -> C02::solve;
            case 3 -> C03::solve;
            case 4 -> C04::solve;
            case 5 -> C05::solve;
            case 6 -> C06::solve;
            case 7 -> C07::solve;
            case 8 -> C08::solve;
            case 9 -> C09::solve;
            case 10 -> C10::solve;
            case 11 -> C11::solve;
            case 12 -> C12::solve;
            case 13 -> C13::solve;
            case 14 -> C14::solve;
            case 15 -> C15::solve;
            case 16 -> C16::solve;
            default -> throw new IllegalArgumentException("no such challenge " + n);
        };

        long start = System.nanoTime();
        var result = solve.get();
        long elapsedUs = (System.nanoTime() - start) / 1000;

        var trace = new LinkedHashMap<String, Object>();
        trace.put("challenge", n);
        trace.put("language", "java");
        trace.put("answer", result.answer());
        trace.put("elapsed_us", elapsedUs);
        trace.put("data", result.data());
        byte[] out = Json.write(trace).getBytes(StandardCharsets.US_ASCII);
        System.out.write(out, 0, out.length);
        System.out.flush();
    }
}
