using System;
using LegitAuth;

class Program
{
    static void Main(string[] args)
    {
        LegitAuthApp.init("YourAppName", "YourOwnerId", "YourAppSecret", "1.0");

        Console.Write("Enter License Key: ");
        string key = Console.ReadLine();

        if (LegitAuthApp.license_sync(key))
        {
            Console.WriteLine("Authorized! User: " + LegitAuthApp.user_data.username);
        }
        else
        {
            Console.WriteLine("Error: " + LegitAuthApp.response.message);
        }
    }
}
