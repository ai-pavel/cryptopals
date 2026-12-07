import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.LinkedHashMap;
import java.util.function.Supplier;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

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
            case 17 -> C17::solve;
            case 18 -> C18::solve;
            case 19 -> C19::solve;
            case 20 -> C20::solve;
            case 21 -> C21::solve;
            case 22 -> C22::solve;
            case 23 -> C23::solve;
            case 24 -> C24::solve;
            case 25 -> C25::solve;
            case 26 -> C26::solve;
            case 27 -> C27::solve;
            case 28 -> C28::solve;
            case 29 -> C29::solve;
            case 30 -> C30::solve;
            case 31 -> C31::solve;
            case 32 -> C32::solve;
            case 33 -> C33::solve;
            case 34 -> C34::solve;
            case 35 -> C35::solve;
            case 36 -> C36::solve;
            case 37 -> C37::solve;
            case 38 -> C38::solve;
            case 39 -> C39::solve;
            case 40 -> C40::solve;
            case 41 -> C41::solve;
            case 42 -> C42::solve;
            case 43 -> C43::solve;
            case 44 -> C44::solve;
            case 45 -> C45::solve;
            case 46 -> C46::solve;
            case 47 -> C47::solve;
            case 48 -> C48::solve;
            case 49 -> C49::solve;
            case 50 -> C50::solve;
            case 51 -> C51::solve;
            case 52 -> C52::solve;
            case 53 -> C53::solve;
            case 54 -> C54::solve;
            case 55 -> C55::solve;
            case 57 -> C57::solve;
            case 58 -> C58::solve;
            case 59 -> C59::solve;
            case 61 -> C61::solve;
            default -> throw new IllegalArgumentException("no such challenge " + n);
        };

        warmUpAes();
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

    /**
     * The first use of the JDK's cipher framework costs about 30 ms of one-off set-up. It is done
     * before the timer starts, like process start-up, so the time measures the solution itself.
     */
    private static void warmUpAes() {
        try {
            var cipher = Cipher.getInstance("AES/ECB/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "AES"));
            cipher.doFinal(new byte[16]);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
