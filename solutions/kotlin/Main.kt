import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import kotlin.time.measureTimedValue

/**
 * Runs one challenge: java -cp .build/kotlin/cryptopals.jar MainKt <number>.
 *
 * Prints a JSON trace to stdout: {challenge, language, answer, elapsed_us, data}.
 */
fun main(args: Array<String>) {
    // Several numbers: a build-time training run that only loads classes for the class-data archive.
    if (args.size > 1) {
        args.forEach { solve(it.toInt()) }
        return
    }
    val n = args[0].toInt()
    warmUpAes()
    val (solution, elapsed) = measureTimedValue { solve(n) }
    print(Json.write(mapOf(
        "challenge" to n,
        "language" to "kotlin",
        "answer" to solution.answer,
        "elapsed_us" to elapsed.inWholeMicroseconds,
        "data" to solution.data,
    )))
}

/**
 * The first use of the JDK's cipher framework costs about 30 ms of one-off set-up. It is done
 * before the timer starts, like process start-up, so the time measures the solution itself.
 */
fun warmUpAes() {
    Cipher.getInstance("AES/ECB/NoPadding").run {
        init(Cipher.ENCRYPT_MODE, SecretKeySpec(ByteArray(16), "AES"))
        doFinal(ByteArray(16))
    }
}

/** The registry of solvers. A `when` keeps the other challenges' objects uninitialised. */
fun solve(n: Int): Solution = when (n) {
    1 -> C01.solve()
    2 -> C02.solve()
    3 -> C03.solve()
    4 -> C04.solve()
    5 -> C05.solve()
    6 -> C06.solve()
    7 -> C07.solve()
    8 -> C08.solve()
    9 -> C09.solve()
    10 -> C10.solve()
    11 -> C11.solve()
    12 -> C12.solve()
    13 -> C13.solve()
    14 -> C14.solve()
    15 -> C15.solve()
    16 -> C16.solve()
    17 -> C17.solve()
    18 -> C18.solve()
    19 -> C19.solve()
    20 -> C20.solve()
    21 -> C21.solve()
    22 -> C22.solve()
    23 -> C23.solve()
    24 -> C24.solve()
    25 -> C25.solve()
    26 -> C26.solve()
    27 -> C27.solve()
    28 -> C28.solve()
    29 -> C29.solve()
    30 -> C30.solve()
    31 -> C31.solve()
    32 -> C32.solve()
    33 -> C33.solve()
    34 -> C34.solve()
    35 -> C35.solve()
    36 -> C36.solve()
    37 -> C37.solve()
    38 -> C38.solve()
    39 -> C39.solve()
    40 -> C40.solve()
    41 -> C41.solve()
    42 -> C42.solve()
    43 -> C43.solve()
    44 -> C44.solve()
    45 -> C45.solve()
    46 -> C46.solve()
    47 -> C47.solve()
    48 -> C48.solve()
    49 -> C49.solve()
    50 -> C50.solve()
    51 -> C51.solve()
    52 -> C52.solve()
    53 -> C53.solve()
    54 -> C54.solve()
    55 -> C55.solve()
    57 -> C57.solve()
    58 -> C58.solve()
    59 -> C59.solve()
    61 -> C61.solve()
    else -> throw IllegalArgumentException("no such challenge $n")
}
